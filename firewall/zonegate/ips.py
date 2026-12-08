"""Intrusion prevention.

Traffic the access rules allowed is handed to Suricata, an open-source
inspection engine, which compares it with a set of signatures and reports
or drops what matches.  This module turns the firewall's configuration into
Suricata's configuration and rule file, runs and watches the process, keeps
the signature set up to date and reads the events the engine reports.

The firewall never edits a publisher's signature beyond its first word
("alert" becomes "drop" when the chosen protection level says so).
"""

import hashlib
import io
import ipaddress
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import tarfile
import threading
import time
import zlib

from . import model
from .tail import follow
from .updater import UpdateError, http_fetch

QUEUE_BASE = 80             # kernel queue numbers the engine listens on
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_UNPACKED = 256 * 1024 * 1024
MAX_AGE = 24 * 3600
EVE_LIMIT = 4 * 1024 * 1024
RUN_AS = "zgips"            # unprivileged account the installer creates for the engine
SELF_TEST_SID = 9900001
SELF_TEST_PATH = "/firewall-inspection-test"
APP_SID_BASE = 9910000

# What each protection level drops, by the publisher's own severity label.
LEVELS = {"monitor": (), "critical": ("Critical",), "major": ("Critical", "Major")}
# Signature groups that are leads for an analyst rather than proof of an
# attack.  They are reported but never dropped by a protection level.
NEVER_BLOCK = {"hunting", "info", "ja3", "retired", "deleted"}

_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,60}\.rules$")
_SID = re.compile(r"[;(]\s*sid\s*:\s*(\d+)\s*;")
_SEVERITY = re.compile(r"signature_severity (\w+)")
_SETS_STATE = re.compile(r"(?:flowbits|xbits|flowint)\s*:\s*(?:set|toggle|unset|\w+\s*,\s*[=+-])")


class IpsError(Exception):
    pass


def category_of(filename):
    name = filename[:-len(".rules")]
    return name[len("emerging-"):] if name.startswith("emerging-") else name


def engine_version(binary="suricata"):
    """The installed engine's version, e.g. '7.0.3', or '' if it is not installed."""
    path = shutil.which(binary)
    if not path:
        return ""
    try:
        out = subprocess.run([path, "-V"], capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    m = re.search(r"version (\d+\.\d+\.\d+)", out)
    return m.group(1) if m else ""


class RuleStore:
    """The downloaded signature set, kept as the publisher's own files."""

    def __init__(self, data_dir, fetch=http_fetch):
        self.base = os.path.join(data_dir, "ips")
        self.dir = os.path.join(self.base, "source")
        os.makedirs(self.base, mode=0o755, exist_ok=True)
        self.fetch = fetch
        self.error = ""
        self.lock = threading.Lock()

    def files(self):
        """[(category, path)] in a stable order."""
        try:
            names = sorted(n for n in os.listdir(self.dir) if _FILE.match(n))
        except OSError:
            return []
        return [(category_of(n), os.path.join(self.dir, n)) for n in names]

    def classification(self):
        path = os.path.join(self.dir, "classification.config")
        return path if os.path.exists(path) else ""

    def updated(self):
        try:
            return int(os.path.getmtime(os.path.join(self.dir, ".updated")))
        except OSError:
            return None

    def unpack(self, raw):
        """Store the rule files from a .tar.gz archive; return how many there were.

        Only plain files with a rule-file name are taken, and they are written
        under names of our choosing, so nothing in the archive can place a
        file anywhere else.
        """
        found, total = {}, 0
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tar:
                for member in tar:
                    name = os.path.basename(member.name)
                    if not member.isfile() or not (_FILE.match(name) or name == "classification.config"):
                        continue
                    if member.name.startswith("/") or ".." in member.name.split("/"):
                        continue  # an honest archive has no such paths; take nothing from them
                    total += member.size
                    if total > MAX_UNPACKED:
                        raise IpsError("the signature set is larger than allowed")
                    found[name] = tar.extractfile(member).read()
        except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
            raise IpsError("the signature set could not be read: %s" % exc)
        rules = [n for n in found if n != "classification.config"]
        if not any(b"sid:" in found[n] for n in rules):
            raise IpsError("the download contained no signatures")
        with self.lock:
            fresh, old = self.dir + ".new", self.dir + ".old"
            shutil.rmtree(fresh, ignore_errors=True)
            os.makedirs(fresh, mode=0o755)
            for name, data in found.items():
                with open(os.path.join(fresh, name), "wb") as fh:
                    fh.write(data)
            with open(os.path.join(fresh, ".updated"), "w") as fh:
                fh.write("%d\n" % time.time())
            shutil.rmtree(old, ignore_errors=True)
            if os.path.isdir(self.dir):
                os.rename(self.dir, old)
            os.rename(fresh, self.dir)
            shutil.rmtree(old, ignore_errors=True)
        return len(rules)

    def download(self, url, version):
        try:
            count = self.unpack(self.fetch(url.replace("{version}", version or "7.0.3"), MAX_ARCHIVE))
            self.error = ""
            return count
        except (IpsError, UpdateError) as exc:  # a failed download must never break the firewall
            self.error = str(exc)[:200]
            return None

    def update(self, cfg, version, force=False):
        """Download the set if it is missing or a day old; True if it changed."""
        ips = cfg["ips"]
        if not ips["enabled"] or not ips["rules_url"]:
            return False
        stamp = self.updated()
        if not force and stamp and time.time() - stamp < MAX_AGE:
            return False
        return self.download(ips["rules_url"], version) is not None


def app_block_rules(cfg):
    """Signatures that stop blocked applications by the name inside the traffic.

    The web filter stops a blocked application at the name lookup, which a
    device can avoid by using another DNS server.  These match the site
    name the device sends when it connects, wherever it looked the name up.
    """
    flt = cfg["dns"]["filter"]
    out, sid = [], APP_SID_BASE
    for name in sorted(set(flt["block_apps"])):
        for domain in sorted(set(model.app_domains(cfg, [name]))):
            tail = "classtype:policy-violation; sid:%d; rev:1; metadata:signature_severity Policy;)"
            head = 'msg:"Blocked application: %s"; ' % name
            # TCP connections are tagged so the firewall refuses them at once
            # and the user is not left waiting; QUIC is simply dropped and
            # the browser falls back to TCP.
            refuse = " nfq_set_mark:0x%x/0x%x;" % (model.REFUSE_MARK, model.REFUSE_MARK)
            for proto, action, buffer_, extra in (
                ("tls", "alert", "tls.sni", " nocase;" + refuse),
                ("http", "alert", "http.host", refuse),   # this buffer is already lower-case
                ("quic", "drop", "quic.sni", " nocase;"),
            ):
                out.append('%s %s any any -> any any (%sflow:to_server; %s; dotprefix; content:".%s"; endswith;%s %s'
                           % (action, proto, head, buffer_, domain.lower(), extra, tail % sid))
                sid += 1
    return out


def build_rules(cfg, store):
    """Return (rule file text, counts) for the configuration."""
    ips = cfg["ips"]
    ignore = {e["sid"] for e in ips["ignore"]}
    force = {e["sid"] for e in ips["block"]}
    blocking = LEVELS[ips["level"]]
    counts = {"loaded": 0, "blocking": 0, "ignored": 0, "skipped": 0, "applications": 0}
    seen = set()
    out = [
        "# Generated by the firewall manager. Do not edit: changes are overwritten.",
        '%s http any any -> any any (msg:"Self-test: inspection is working"; flow:established,to_server; '
        'http.uri; content:"%s"; classtype:misc-attack; sid:%d; rev:1; metadata:signature_severity Test;)'
        % ("drop" if blocking else "alert", SELF_TEST_PATH, SELF_TEST_SID),
    ]
    seen.add(SELF_TEST_SID)
    for line in app_block_rules(cfg):
        out.append(line)
        seen.add(int(_SID.search(line).group(1)))
        counts["applications"] += 1

    for category, path in store.files():
        try:
            fh = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                if not line.startswith("alert "):  # the publisher ships unused signatures commented out
                    continue
                m = _SID.search(line)
                if not m:
                    continue
                sid = int(m.group(1))
                if sid in seen:
                    continue
                if sid in ignore:
                    counts["ignored"] += 1
                    continue
                sev = _SEVERITY.search(line)
                sev = sev.group(1) if sev else "Unknown"
                helper = "noalert" in line          # sets state for other signatures, reports nothing
                if (sev == "Informational" and not ips["informational"] and sid not in force
                        and not _SETS_STATE.search(line)):
                    counts["skipped"] += 1
                    continue
                drop = not helper and (sid in force or (sev in blocking and category not in NEVER_BLOCK))
                seen.add(sid)
                counts["loaded"] += 1
                counts["blocking"] += drop
                out.append(("drop" + line[5:] if drop else line).rstrip("\n"))

    for line in ips["custom"].splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SID.search(line)
        sid = int(m.group(1)) if m else None
        if sid is None or sid in seen:
            continue
        if sid in ignore:
            counts["ignored"] += 1
            continue
        seen.add(sid)
        counts["loaded"] += 1
        counts["blocking"] += line.startswith(("drop", "reject"))
        out.append(line)
    return "\n".join(out) + "\n", counts


def render_config(cfg, rule_dir, log_dir, classification):
    """Suricata's configuration file for this firewall configuration."""
    ips = cfg["ips"]
    home = "[%s]" % ",".join(str(ipaddress.IPv4Network(n, strict=False)) for n in ips["home"])
    servers = ("HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS", "TELNET_SERVERS", "DC_SERVERS",
               "DNP3_SERVER", "DNP3_CLIENT", "MODBUS_CLIENT", "MODBUS_SERVER", "ENIP_CLIENT", "ENIP_SERVER")
    lenient = ips["on_failure"] == "allow"
    lines = [
        "%YAML 1.1",
        "---",
        "# Generated by the firewall manager. Do not edit: changes are overwritten.",
        "vars:",
        "  address-groups:",
        '    HOME_NET: "%s"' % home,
        '    EXTERNAL_NET: "!$HOME_NET"',
    ] + ['    %s: "$HOME_NET"' % name for name in servers] + [
        '    AIM_SERVERS: "$EXTERNAL_NET"',
        "  port-groups:",
        '    HTTP_PORTS: "80"',
        '    SHELLCODE_PORTS: "!80"',
        "    ORACLE_PORTS: 1521",
        "    SSH_PORTS: 22",
        "    DNP3_PORTS: 20000",
        "    MODBUS_PORTS: 502",
        '    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"',
        "    FTP_PORTS: 21",
        "    GENEVE_PORTS: 6081",
        "    VXLAN_PORTS: 4789",
        "    TEREDO_PORTS: 3544",
        "default-log-dir: %s" % log_dir,
        "default-rule-path: %s" % rule_dir,
        "rule-files:",
        "  - active.rules",
        "classification-file: %s" % classification,
        "reference-config-file: /etc/suricata/reference.config",
        "runmode: workers",
        "stats:",
        "  enabled: no",
        "outputs:",
        "  - eve-log:",
        "      enabled: yes",
        "      filetype: regular",
        "      filename: eve.json",
        "      types:",
        "        - alert",
        "logging:",
        "  default-log-level: notice",
        "  outputs:",
        "    - console:",
        "        enabled: no",
        "    - file:",
        "        enabled: yes",
        "        filename: engine.log",
        "nfq:",
        "  mode: accept",
        "  fail-open: %s" % ("yes" if lenient else "no"),
        "stream:",
        "  inline: auto",
        # Connections that were already open when the engine started, or that
        # it cannot follow, are left alone unless the administrator chose to
        # block whatever cannot be inspected.
        "exception-policy: %s" % ("ignore" if lenient else "drop-flow"),
        "unix-command:",
        "  enabled: no",
    ]
    return "\n".join(lines) + "\n"


def event_record(obj, informational=False):
    """Turn one event the engine reported into a threat log record, or None."""
    if not isinstance(obj, dict) or obj.get("event_type") != "alert":
        return None
    alert = obj.get("alert") if isinstance(obj.get("alert"), dict) else {}
    meta = alert.get("metadata") if isinstance(alert.get("metadata"), dict) else {}
    labels = meta.get("signature_severity")
    severity = str(labels[0]) if isinstance(labels, list) and labels else ""
    if not severity:  # only the administrator's own signatures carry no label
        severity = {1: "Major", 2: "Minor"}.get(alert.get("severity"), "Low")
    sid = alert.get("signature_id")
    # Application blocks on TCP are refused by the firewall's own rules.
    blocked = alert.get("action") == "blocked" or (isinstance(sid, int) and APP_SID_BASE <= sid < APP_SID_BASE + 90000)
    if severity == "Informational" and not informational and not blocked:
        return None   # whatever was blocked is always shown
    detail = ""
    http, tls, dns, quic = (obj.get(k) if isinstance(obj.get(k), dict) else {} for k in ("http", "tls", "dns", "quic"))
    if http.get("hostname"):
        detail = str(http["hostname"]) + str(http.get("url", ""))
    elif tls.get("sni"):
        detail = str(tls["sni"])
    elif quic.get("sni"):
        detail = str(quic["sni"])
    elif isinstance(dns.get("query"), list) and dns["query"] and isinstance(dns["query"][0], dict):
        detail = str(dns["query"][0].get("rrname", ""))
    return {
        "time": time.time(),
        "action": "blocked" if blocked else "detected",
        "sid": alert.get("signature_id"),
        "signature": str(alert.get("signature", ""))[:200],
        "category": str(alert.get("category", ""))[:100],
        "severity": severity[:20],
        "proto": str(obj.get("proto", "")).lower(),
        "app": str(obj.get("app_proto", ""))[:20],
        "src": str(obj.get("src_ip", "")),
        "sport": obj.get("src_port"),
        "dst": str(obj.get("dest_ip", "")),
        "dport": obj.get("dest_port"),
        "detail": detail[:200],
    }


def summarise(records, top=6):
    """Counts for the threat log's header."""
    import collections
    blocked = sum(r.get("action") == "blocked" for r in records)
    names = collections.Counter(r.get("signature", "?") for r in records)
    sources = collections.Counter(r.get("src", "?") for r in records)
    return {
        "total": len(records), "blocked": blocked, "detected": len(records) - blocked,
        "since": records[-1].get("time") if records else None,
        "signatures": [{"name": n, "count": c} for n, c in names.most_common(top)],
        "sources": [{"name": n, "count": c} for n, c in sources.most_common(top)],
    }


class IpsManager:
    """Runs the inspection engine and keeps it in step with the configuration."""

    live = True

    def __init__(self, data_dir, store, binary="suricata"):
        self.store = store
        self.binary = binary
        self.dir = store.base
        if self._account() and os.path.isdir("/run"):
            # The firewall's data folder is private to root.  An engine that
            # runs under its own account gets a folder of its own, holding
            # only what it has to read (signatures) and write (its log).
            self.dir = "/run/%s-%s" % (RUN_AS, hashlib.sha256(os.path.abspath(data_dir).encode()).hexdigest()[:8])
        self.log_dir = os.path.join(self.dir, "log")  # made when the engine is first wanted
        self.conf = os.path.join(self.dir, "suricata.yaml")
        self.rules = os.path.join(self.dir, "active.rules")
        self.eve = os.path.join(self.log_dir, "eve.json")
        self.engine_log = os.path.join(self.log_dir, "engine.log")
        self.pid_file = os.path.join(self.log_dir, "engine.pid")
        self.queues = list(range(QUEUE_BASE, QUEUE_BASE + max(1, min(4, os.cpu_count() or 1))))
        self.lock = threading.RLock()
        self.proc = None
        self.wanted = False          # should the engine be running?
        self.informational = False
        self.counts = {}
        self.error = ""
        self._started = 0.0
        self._log_mark = 0
        self._checked = None
        self._version = None
        self._kill_stale()
        threading.Thread(target=self._watchdog, daemon=True).start()

    # -- the engine process --------------------------------------------------
    def version(self):
        if self._version is None:
            self._version = engine_version(self.binary)
        return self._version

    def _kill_stale(self):
        """Stop an engine left behind by a previous manager process."""
        try:
            with open(self.pid_file) as fh:
                pid = int(fh.read().strip())
            with open("/proc/%d/cmdline" % pid, "rb") as fh:
                if self.conf.encode() in fh.read():
                    os.kill(pid, signal.SIGTERM)
                    for _ in range(50):
                        if not os.path.exists("/proc/%d" % pid):
                            break
                        time.sleep(0.1)
        except (OSError, ValueError):
            pass

    def _account(self):
        try:
            return pwd.getpwnam(RUN_AS)
        except KeyError:
            return None

    def _start(self):
        account = self._account()
        if account:
            # The engine reads traffic from strangers; give it an account
            # that owns nothing but its own log folder.
            for path in (self.log_dir, self.eve, self.engine_log):
                try:
                    if not os.path.exists(path):
                        open(path, "a").close()
                    os.chown(path, account.pw_uid, account.pw_gid)
                except OSError:
                    pass
        try:
            os.unlink(self.pid_file)
        except OSError:
            pass
        try:
            self._log_mark = os.path.getsize(self.engine_log)
        except OSError:
            self._log_mark = 0
        args = [self.binary, "-c", self.conf, "-l", self.log_dir, "--pidfile", self.pid_file]
        for number in self.queues:
            args += ["-q", str(number)]
        if account:
            args += ["--user", RUN_AS, "--group", RUN_AS]
        try:
            self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            self.proc = None
            self.error = "the inspection engine could not be started: %s" % exc
            return
        self._started = time.time()
        self.error = ""

    def _stop(self):
        proc, self.proc = self.proc, None
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()

    def _log_since_start(self):
        try:
            with open(self.engine_log, "rb") as fh:
                fh.seek(self._log_mark)
                return fh.read(512 * 1024).decode("utf-8", "replace")
        except OSError:
            return ""

    def _watchdog(self):
        """Restart the engine if it stops while it should be running."""
        while True:
            time.sleep(3)
            with self.lock:
                if not self.wanted or (self.proc and self.proc.poll() is None):
                    continue
                if self.proc is not None:
                    tail = [l for l in self._log_since_start().splitlines() if "Error" in l][-1:]
                    self.error = "the inspection engine stopped" + (": " + tail[0].split("Error:", 1)[-1].strip()[:200]
                                                                    if tail else "")
                    self.proc = None
                if time.time() - self._started >= 30:
                    problem = self.error
                    self._start()
                    self.error = self.error or problem

    def state(self):
        with self.lock:
            if not self.wanted:
                return "off"
            if not self.proc or self.proc.poll() is not None:
                return "failed"
            return "running" if "Engine started" in self._log_since_start() else "starting"

    # -- configuration ---------------------------------------------------------
    def _write(self, path, text):
        with open(path + ".tmp", "w") as fh:
            fh.write(text)
        os.replace(path + ".tmp", path)

    def _read(self, path):
        try:
            with open(path) as fh:
                return fh.read()
        except OSError:
            return None

    def _classification(self):
        """The file that names the signature classes, where the engine can read it."""
        source = self.store.classification()
        if not source:
            return "/etc/suricata/classification.config"
        copy = os.path.join(self.dir, "classification.config")
        try:
            with open(source) as fh:
                text = fh.read()
            if self._read(copy) != text:
                self._write(copy, text)
        except OSError:
            return "/etc/suricata/classification.config"
        return copy

    def check(self, cfg):
        """Raise IpsError if the engine would refuse the new configuration."""
        ips = cfg["ips"]
        if not ips["enabled"]:
            return
        if not shutil.which(self.binary):
            raise IpsError("Intrusion prevention needs the 'suricata' package, which is not installed")
        # The publisher's signatures are skipped one by one if the engine
        # dislikes them; only what the administrator typed is checked here,
        # together with the settings, so an Apply stays quick.
        own = [l for l in build_rules(cfg, _NoSource())[0].splitlines()]
        key = (tuple(own), tuple(ips["home"]), ips["on_failure"])
        if key == self._checked:
            return
        self._prepare()
        work = os.path.join(self.dir, "check")
        os.makedirs(os.path.join(work, "log"), exist_ok=True)
        self._write(os.path.join(work, "active.rules"), "\n".join(own) + "\n")
        self._write(os.path.join(work, "suricata.yaml"),
                    render_config(cfg, work, os.path.join(work, "log"), self._classification()))
        try:
            proc = subprocess.run([self.binary, "-T", "-c", os.path.join(work, "suricata.yaml"),
                                   "-l", os.path.join(work, "log")], capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise IpsError("the inspection engine could not check the configuration: %s" % exc)
        if proc.returncode != 0:
            log = self._read(os.path.join(work, "log", "engine.log")) or proc.stderr
            errors = [l.split("Error:", 1)[-1].strip() for l in log.splitlines() if "Error:" in l]
            try:
                os.unlink(os.path.join(work, "log", "engine.log"))
            except OSError:
                pass
            raise IpsError("the inspection engine rejected the configuration: %s"
                           % (" | ".join(errors[:3])[:500] or "unknown error"))
        self._checked = key

    def apply(self, cfg):
        ips = cfg["ips"]
        with self.lock:
            self.informational = ips["informational"]
            if not ips["enabled"]:
                self.wanted = False
                self.counts = {}
                self.error = ""
                self._stop()
                return
            self._prepare()
            text, self.counts = build_rules(cfg, self.store)
            conf = render_config(cfg, self.dir, self.log_dir, self._classification())
            same_conf = self._read(self.conf) == conf
            same_rules = self._read(self.rules) == text
            self._write(self.rules, text)
            self._write(self.conf, conf)
            self.wanted = True
            if self.proc and self.proc.poll() is None and same_conf:
                if not same_rules:
                    self.proc.send_signal(signal.SIGUSR2)  # load the new signatures without a gap
                return
            self._stop()
            self._start()

    def _prepare(self):
        """Make the engine's working folder, readable by its account."""
        os.makedirs(self.log_dir, mode=0o755, exist_ok=True)
        os.chmod(self.dir, 0o755)

    def stop(self):
        """Stop the engine for good (the manager is shutting down)."""
        with self.lock:
            self.wanted = False
            self._stop()
            if self.dir != self.store.base:
                shutil.rmtree(self.dir, ignore_errors=True)  # the engine's own folder under /run

    def status(self):
        with self.lock:
            return {
                "installed": bool(shutil.which(self.binary)),
                "version": self.version(),
                "state": self.state(),
                "error": self.error,
                "signatures": dict(self.counts),
                "updated": self.store.updated(),
                "download_error": self.store.error,
                "workers": len(self.queues),
                "account": RUN_AS if self._account() else "root",
                "pid": self.proc.pid if self.proc and self.proc.poll() is None else None,
            }

    # -- events ----------------------------------------------------------------
    def watch(self, report, pause=1.0):
        """Call report(record) for each threat the engine reports."""
        threading.Thread(target=self._follow_events, args=(report, pause), daemon=True).start()

    def _follow_events(self, report, pause):
        recent = {}

        def line(text):
            record = event_record(json.loads(text), self.informational)
            if not record:
                return
            # One attack usually trips the same signature several times.
            key = (record["sid"], record["src"], record["dst"], record["action"])
            if record["time"] - recent.get(key, 0) < 10:
                return
            if len(recent) > 5000:
                recent.clear()
            recent[key] = record["time"]
            report(record)

        follow(self.eve, line, EVE_LIMIT, pause)


class _NoSource:
    """A signature source with nothing downloaded."""

    def files(self):
        return []


class NoIps:
    """Stand-in for dry-run mode: nothing is started."""

    live = False
    queues = [QUEUE_BASE]

    def __init__(self, store=None):
        self.store = store
        self.counts = {}

    def check(self, cfg):
        pass

    def apply(self, cfg):
        self.counts = build_rules(cfg, self.store or _NoSource())[1] if cfg["ips"]["enabled"] else {}

    def stop(self):
        pass

    def watch(self, report, pause=1.0):
        pass

    def version(self):
        return engine_version()

    def status(self):
        return {"installed": bool(shutil.which("suricata")), "version": self.version(), "state": "off", "error": "",
                "signatures": dict(self.counts),
                "updated": self.store.updated() if self.store else None, "download_error": "", "workers": 1,
                "account": "root", "pid": None}
