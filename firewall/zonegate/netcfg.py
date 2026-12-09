"""Network ports, VLANs, internet connections and routes.

The firewall manager configures the interfaces listed under ``network`` in
the configuration itself, with the ``ip`` command.  Everything not listed
there is left to the operating system, so nothing changes on a machine
until an administrator asks for it.

Addresses from a provider come from two small client programs that this
module starts and watches: ``udhcpc`` for DHCP and ``pppd`` for PPPoE.  The
clients only *report* what they were given (see REPORT below); adding
addresses, routes and DNS servers is done here, in one place.
"""

import collections
import ipaddress
import json
import os
import shutil
import signal
import subprocess
import threading
import time

# Routes added by this program carry this protocol number, which is how it
# tells its own routes from the operating system's.
ROUTE_PROTO = "157"  # a number no routing program uses

NM_FILE = "NetworkManager/conf.d/90-firewall-manager.conf"
NETWORKD_FILE = "systemd/network/05-firewall-manager.network"

# The clients run this with the provider's answer in the environment.  It
# appends one line to the events file and does nothing else.
REPORT = """#!/bin/sh
# Written by the firewall manager at every start; do not edit.
dir=${0%/*}
case "${0##*/}" in
ppp-up)   name=$IFNAME; event=up ;;
ppp-down) name=$IFNAME; event=down ;;
*)        name=$interface; event=$1 ;;
esac
[ -n "$name" ] || exit 0
umask 077
printf '%s|%s|%s|%s|%s|%s|%s|%s\\n' "$event" "$name" "${ip:-$IPLOCAL}" "$mask" "$router" \\
    "${dns:-$DNS1 $DNS2}" "$lease" "$IPREMOTE" >> "$dir/events"
"""


class NetworkError(Exception):
    pass


def _run(*cmd, timeout=20):
    try:
        proc = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return proc.returncode == 0, (proc.stdout if proc.returncode == 0 else proc.stderr).strip()


def _ip_json(*args):
    ok, out = _run("ip", "-j", *args)
    if not ok:
        return []
    try:
        rows = json.loads(out or "[]")
    except ValueError:
        return []
    return rows if isinstance(rows, list) else []


def entries(cfg):
    """The interfaces this program configures, in the order they are built."""
    order = {"ethernet": 0, "vlan": 1, "pppoe": 2}
    rows = [e for e in cfg["network"]["interfaces"] if e["enabled"]]
    return sorted(rows, key=lambda e: order.get(e["type"], 9))


def link_kind(row):
    """What a row of `ip -j -d addr` is, in the words the interface uses."""
    kind = (row.get("linkinfo") or {}).get("info_kind", "")
    if kind == "vlan":
        return "vlan"
    if row.get("link_type") == "ppp":
        return "pppoe"
    if kind == "wireguard":
        return "vpn"
    if row.get("link_type") == "ether" and kind in ("", "veth"):
        return "ethernet"
    return "other"


def live_links():
    """Every interface on the machine except loopback, with its addresses."""
    out = []
    for row in _ip_json("-d", "addr", "show"):
        name = row.get("ifname", "")
        if not name or name == "lo":
            continue
        flags = row.get("flags") or []
        info = (row.get("linkinfo") or {}).get("info_data") or {}
        out.append({
            "name": name,
            "kind": link_kind(row),
            "up": "UP" in flags,
            "carrier": "LOWER_UP" in flags,
            "mac": row.get("address", "") if row.get("link_type") == "ether" else "",
            "mtu": row.get("mtu", 0),
            "parent": row.get("link", "") or "",
            "vlan": info.get("id", 0) if link_kind(row) == "vlan" else 0,
            "addresses": ["%s/%s" % (a.get("local"), a.get("prefixlen"))
                          for a in row.get("addr_info", [])
                          if a.get("family") == "inet" and a.get("scope") == "global"],
            "dynamic": any(a.get("dynamic") for a in row.get("addr_info", []) if a.get("family") == "inet"),
        })
    return out


def live_routes():
    out = []
    for row in _ip_json("-4", "route", "show", "table", "main"):
        if row.get("type") not in (None, "unicast"):
            continue
        out.append({
            "destination": "0.0.0.0/0" if row.get("dst") == "default" else _with_prefix(row.get("dst", "")),
            "gateway": row.get("gateway", ""),
            "interface": row.get("dev", ""),
            "metric": row.get("metric", 0),
            "ours": str(row.get("protocol", "")) == ROUTE_PROTO,
            "source": str(row.get("protocol", "")),
        })
    return out


def _with_prefix(dst):
    return dst if "/" in dst else dst + "/32"


def dhcp_client():
    """The command that starts the DHCP client, or None when there is none."""
    if shutil.which("udhcpc"):
        return ["udhcpc"]
    if shutil.which("busybox"):
        ok, out = _run("busybox", "--list")
        if ok and "udhcpc" in out.split():
            return ["busybox", "udhcpc"]
    return None


def pppoe_plugin():
    """The PPPoE plugin as pppd wants it named, or None."""
    if not shutil.which("pppd"):
        return None
    for base in ("/usr/lib/pppd", "/usr/lib64/pppd", "/usr/lib/x86_64-linux-gnu/pppd", "/usr/lib/aarch64-linux-gnu/pppd"):
        try:
            versions = sorted(os.listdir(base))
        except OSError:
            continue
        for version in versions:
            for name in ("pppoe.so", "rp-pppoe.so"):
                if os.path.exists(os.path.join(base, version, name)):
                    return name
    return None


def dhcp_args(client, name, script, hostname="", last_ip=""):
    args = list(client) + ["-f", "-i", name, "-s", script, "-t", "4", "-T", "3", "-A", "15"]
    if hostname:
        args += ["-x", "hostname:%s" % hostname]
    if last_ip:
        args += ["-r", last_ip]
    return args


def _quote(text):
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def pppd_options(entry, password, plugin, up, down):
    """The options file for one PPPoE connection."""
    mtu = entry["mtu"] or 1492
    return "\n".join([
        "# Written by the firewall manager; holds a password.",
        "plugin %s" % plugin,
        "nic-%s" % entry["parent"],
        "ifname %s" % entry["name"],
        "user %s" % _quote(entry["username"]),
        "password %s" % _quote(password),
        "hide-password", "noauth", "noipdefault", "noipv6", "nodetach",
        "persist", "maxfail 0", "holdoff 5",
        "lcp-echo-interval 10", "lcp-echo-failure 4",
        "mtu %d" % mtu, "mru %d" % mtu,
        "usepeerdns", "nodefaultroute",
        "ip-up-script %s" % up, "ip-down-script %s" % down,
    ]) + "\n"


def parse_event(line):
    """One line of the events file -> dict, or None if it is not usable.

    The values come from a DHCP or PPPoE server, so nothing is trusted:
    every address is parsed and anything odd drops the whole line.
    """
    parts = line.strip().split("|")
    if len(parts) != 8:
        return None
    event, name, ip, mask, router, dns, lease, peer = parts
    if event not in ("bound", "renew", "deconfig", "nak", "leasefail", "up", "down") or not name:
        return None
    out = {"event": event, "name": name}
    try:
        if ip:
            out["ip"] = str(ipaddress.IPv4Address(ip))
        if mask:
            prefix = int(mask)
            if not 1 <= prefix <= 32:
                return None
            out["prefix"] = prefix
        out["router"] = [str(ipaddress.IPv4Address(r)) for r in router.split()][:1]
        out["dns"] = [str(ipaddress.IPv4Address(d)) for d in dns.split()][:3]
        out["lease"] = max(60, min(int(lease), 365 * 86400)) if lease else 0
        out["peer"] = str(ipaddress.IPv4Address(peer)) if peer else ""
    except ValueError:
        return None
    if event in ("bound", "renew") and ("ip" not in out or "prefix" not in out):
        return None
    if event == "up" and "ip" not in out:
        return None
    return out


def wanted_routes(cfg, leases):
    """Routes this program should have installed, as a list of dicts."""
    out = []
    for e in entries(cfg):
        lease = leases.get(e["name"])
        if e["type"] == "pppoe":
            if lease and e["default_route"]:
                out.append({"destination": "0.0.0.0/0", "gateway": "", "interface": e["name"], "metric": e["metric"]})
        elif e["mode"] == "static":
            if e["gateway"]:
                out.append({"destination": "0.0.0.0/0", "gateway": e["gateway"], "interface": e["name"],
                            "metric": e["metric"]})
        elif e["mode"] == "dhcp":
            if lease and lease.get("router") and e["default_route"]:
                out.append({"destination": "0.0.0.0/0", "gateway": lease["router"], "interface": e["name"],
                            "metric": e["metric"]})
    for r in cfg["network"]["routes"]:
        if r["enabled"]:
            out.append({"destination": str(ipaddress.IPv4Network(r["destination"], strict=False)),
                        "gateway": r["gateway"], "interface": r["interface"], "metric": r["metric"]})
    return out


def _route_key(r):
    return (r["destination"], r["metric"])


def carry_over(want, links, routes, known, now):
    """Stand-in leases for ports on DHCP that are about to be taken over.

    The operating system removes the address it obtained the moment it lets
    go of a port.  With the address and router remembered here the
    connection is back at once; the provider's own answer then replaces the
    stand-in, and without an answer it runs out after 45 seconds."""
    out = {}
    for e in want:
        name = e["name"]
        if e["type"] == "pppoe" or e["mode"] != "dhcp" or name in known:
            continue
        have = (links.get(name) or {}).get("addresses") or []
        if len(have) != 1:
            continue
        try:
            addr = ipaddress.IPv4Interface(have[0])
        except ValueError:
            continue
        router = next((r["gateway"] for r in routes if r["destination"] == "0.0.0.0/0"
                       and r["interface"] == name and r["gateway"]), "")
        out[name] = {"ip": str(addr.ip), "prefix": addr.network.prefixlen, "router": router, "dns": [],
                     "expires": int(now) + 45, "since": int(now), "provisional": True}
    return out


def claim_files(names):
    """Files that tell the operating system to leave these interfaces alone.

    Maps a path under /etc to its text, or to None when it should not exist.
    """
    names = sorted(names)
    if not names:
        return {NM_FILE: None, NETWORKD_FILE: None}
    head = "# Written by the firewall manager, which configures these interfaces itself.\n"
    return {
        NM_FILE: head + "[keyfile]\nunmanaged-devices+=%s\n" % ";".join("interface-name:%s" % n for n in names),
        NETWORKD_FILE: head + "[Match]\nName=%s\n\n[Link]\nUnmanaged=yes\n" % " ".join(names),
    }


class Client:
    """One DHCP or PPPoE client process and the last things it said."""

    def __init__(self, kind, key, argv):
        self.kind, self.key, self.argv = kind, key, argv
        self.proc = None
        self.lines = collections.deque(maxlen=40)
        self.started = 0.0
        self.fails = 0
        self.retry_at = 0.0

    def start(self):
        self.lines.clear()
        self.started = time.time()
        try:
            self.proc = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, text=True, errors="replace")
        except OSError as exc:
            self.proc = None
            self.lines.append(str(exc))
            return
        threading.Thread(target=self._read, args=(self.proc,), daemon=True).start()

    def _read(self, proc):
        try:
            for line in proc.stdout:
                self.lines.append(line.rstrip())
        except (OSError, ValueError):
            pass

    def alive(self):
        return bool(self.proc and self.proc.poll() is None)

    def stop(self):
        if self.alive():
            self.proc.terminate()
            try:
                self.proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None


class Network:
    live = True

    def __init__(self, data_dir, etc="/etc", resolv="/etc/resolv.conf"):
        self.dir = os.path.join(data_dir, "network")
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.etc = etc
        self.resolv = resolv
        self.lock = threading.RLock()
        self.clients = {}
        self.errors = {}        # interface -> what is wrong with it right now
        self.route_errors = {}  # "destination metric" -> why it is not installed
        self.cfg = None
        self.thread = None
        self.heal_until = 0.0
        self.last_pass = 0.0
        self._dns_done = None
        self._offset = 0
        self._p_state = os.path.join(self.dir, "state.json")
        self._p_secrets = os.path.join(self.dir, "secrets.json")
        self._p_events = os.path.join(self.dir, "events")
        self._p_pids = os.path.join(self.dir, "pids.json")
        self.script = os.path.join(self.dir, "report.sh")
        state = self._read_json(self._p_state, {})
        self.applied = state.get("applied") or {}      # name -> entry as last applied
        self.active = bool(state.get("active"))        # anything of ours on the machine
        self.created = set(state.get("created") or [])  # VLAN links this program made
        self.claimed = set(state.get("claimed") or [])
        self.leases = {k: v for k, v in (state.get("leases") or {}).items() if isinstance(v, dict)}
        self._kill_stale()
        self._write(self.script, REPORT, 0o700)
        for alias in ("ppp-up", "ppp-down"):
            path = os.path.join(self.dir, alias)
            if not os.path.islink(path):
                try:
                    os.symlink("report.sh", path)
                except OSError:
                    pass
        self._write(self._p_events, "", 0o600)

    # -- small helpers ---------------------------------------------------------
    @staticmethod
    def _read_json(path, default):
        try:
            with open(path) as fh:
                data = json.load(fh)
            return data if isinstance(data, type(default)) else default
        except (OSError, ValueError):
            return default

    @staticmethod
    def _write(path, text, mode=0o600):
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)

    def _save(self):
        self._write(self._p_state, json.dumps({
            "applied": self.applied, "created": sorted(self.created), "claimed": sorted(self.claimed),
            "leases": self.leases, "active": self.active}, indent=1))
        self._write(self._p_pids, json.dumps({n: c.proc.pid for n, c in self.clients.items() if c.alive()}))

    def _kill_stale(self):
        """Stop clients left behind by a previous manager process."""
        for pid in self._read_json(self._p_pids, {}).values():
            try:
                with open("/proc/%d/cmdline" % int(pid), "rb") as fh:
                    if self.dir.encode() in fh.read():
                        os.kill(int(pid), signal.SIGTERM)
            except (OSError, ValueError):
                pass

    # -- PPPoE passwords: kept out of the configuration ------------------------
    def set_secret(self, name, password):
        with self.lock:
            secrets = self._read_json(self._p_secrets, {})
            if password:
                secrets[name] = password
            else:
                secrets.pop(name, None)
            self._write(self._p_secrets, json.dumps(secrets))

    def has_secret(self, name):
        return bool(self._read_json(self._p_secrets, {}).get(name))

    # -- checks before a change is applied -------------------------------------
    def _changed(self, entry):
        return self.applied.get(entry["name"]) != entry

    def check(self, cfg):
        """Raise NetworkError for a change that cannot work on this machine."""
        want = entries(cfg)
        if any(e["type"] != "pppoe" and e["mode"] == "dhcp" for e in want) and not dhcp_client():
            raise NetworkError("getting an address automatically needs the 'udhcpc' package, which is not installed")
        if any(e["type"] == "pppoe" for e in want) and not pppoe_plugin():
            raise NetworkError("PPPoE needs the 'ppp' package, which is not installed")
        for e in want:
            if e["type"] == "pppoe" and not self.has_secret(e["name"]):
                raise NetworkError("the PPPoE connection %s has no password yet" % e["name"])
            # A port that vanished from a working set-up must not stop the
            # firewall from starting; a new or changed entry must be right.
            if e["type"] == "ethernet" and self._changed(e) and not os.path.isdir("/sys/class/net/%s" % e["name"]):
                raise NetworkError("there is no network port called %s on this machine" % e["name"])

    # -- applying ---------------------------------------------------------------
    def apply(self, cfg):
        with self.lock:
            want = entries(cfg)
            names = {e["name"] for e in want}
            changed = {e["name"] for e in want if self._changed(e)}
            self.cfg = cfg
            wanted = bool(names or any(r["enabled"] for r in cfg["network"]["routes"]))
            if not wanted and not self.active:
                return  # nothing configured here, now or before: leave the machine alone

            for name in [n for n in self.clients if n not in names]:
                self.clients.pop(name).stop()
            for name in [n for n in self.leases if n not in names]:
                del self.leases[name]  # the address itself stays, like a fixed one, for whoever takes the port back
            for name in [n for n in self.created if n not in names]:
                _run("ip", "link", "del", "dev", name)
                self.created.discard(name)
            for name in [n for n in self.errors if n not in names]:
                del self.errors[name]

            carried = carry_over(want, {l["name"]: l for l in live_links()}, live_routes(),
                                 set(self.leases) | self.claimed, time.time())
            if self._claim(names):
                # The operating system lets go at once and takes its addresses
                # with it.  Put them back straight away, look again a few
                # times in the first seconds, and keep correcting for a while.
                for name, lease in carried.items():
                    self.leases.setdefault(name, lease)
                self.heal_until = time.time() + 25
                for _ in range(8):
                    self._converge()
                    time.sleep(0.25)
            self._converge()
            self._dns_done = None
            self._sync_dns()

            failed = sorted(n for n in changed if n in self.errors)
            if failed:
                raise NetworkError("%s: %s" % (failed[0], self.errors[failed[0]]))
            self.applied = {e["name"]: e for e in want}
            self.active = wanted
            self._save()
            if wanted and not self.thread:
                self.thread = threading.Thread(target=self._watch, daemon=True)
                self.thread.start()

    def _claim(self, names):
        """Tell the operating system's network services which interfaces are ours."""
        changed = False
        for unit, rel, reload in (
            ("NetworkManager", NM_FILE, (["nmcli", "general", "reload"], ["systemctl", "reload", "NetworkManager"])),
            ("systemd-networkd", NETWORKD_FILE, (["networkctl", "reload"],)),
        ):
            path = os.path.join(self.etc, rel)
            text = claim_files(names)[rel]
            try:
                with open(path) as fh:
                    current = fh.read()
            except OSError:
                current = None
            if text == current:
                continue
            active = _run("systemctl", "is-active", "--quiet", unit)[0]
            if not active and current is None:
                continue  # that service does not run this machine's network
            try:
                if text is None:
                    os.remove(path)
                else:
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    self._write(path, text, 0o644)
            except OSError:
                continue
            if active:
                for cmd in reload:
                    if shutil.which(cmd[0]) and _run(*cmd)[0]:
                        break
                changed = True
        self.claimed = set(names)
        return changed

    def _converge(self):
        """Make every configured interface match the configuration."""
        cfg = self.cfg
        if cfg is None:
            return
        self.last_pass = time.time()
        links = {l["name"]: l for l in live_links()}
        for e in entries(cfg):
            try:
                self._ensure(e, links, cfg)
            except NetworkError as exc:
                self.errors[e["name"]] = str(exc)
        self._sync_routes()

    def _ensure(self, e, links, cfg):
        name = e["name"]
        if e["type"] == "pppoe":
            self._ensure_pppoe(e, links)
            return
        link = links.get(name)
        if e["type"] == "vlan":
            if link and (link["kind"] != "vlan" or link["vlan"] != e["vlan"] or link["parent"] != e["parent"]):
                if link["kind"] != "vlan":
                    raise NetworkError("another interface is already called %s" % name)
                _run("ip", "link", "del", "dev", name)
                link = None
            if not link:
                if e["parent"] not in links:
                    raise NetworkError("its port %s does not exist" % e["parent"])
                ok, msg = _run("ip", "link", "add", "link", e["parent"], "name", name, "type", "vlan", "id", str(e["vlan"]))
                if not ok:
                    raise NetworkError("could not create the VLAN: %s" % msg)
                self.created.add(name)
                link = {"up": False, "mtu": 0, "addresses": []}
        elif not link:
            raise NetworkError("this port is not on the machine")
        if e["mtu"] and link["mtu"] != e["mtu"]:
            ok, msg = _run("ip", "link", "set", "dev", name, "mtu", str(e["mtu"]))
            if not ok:
                raise NetworkError("could not set the packet size: %s" % msg)
        if not link["up"]:
            ok, msg = _run("ip", "link", "set", "dev", name, "up")
            if not ok:
                raise NetworkError("could not switch the port on: %s" % msg)

        if e["mode"] == "dhcp":
            client = dhcp_client()
            if not client:
                raise NetworkError("the DHCP client (udhcpc) is not installed")
            lease = self._lease(name)
            argv = dhcp_args(client, name, self.script, cfg["system"]["hostname"], lease["ip"] if lease else "")
            self._client(name, "dhcp", (e["type"], e["parent"], e["vlan"]), argv)
            if lease:
                self._addresses(name, ["%s/%s" % (lease["ip"], lease["prefix"])], link["addresses"])
            else:
                # Until the provider has answered, whatever address is on the
                # port stays: taking over a working port must not interrupt it.
                started = self.clients[name].started if name in self.clients else time.time()
                if time.time() - started > 15:
                    raise NetworkError("no DHCP server has answered on this port yet")
        else:
            if name in self.clients:
                self.clients.pop(name).stop()
            self.leases.pop(name, None)
            self._addresses(name, e["addresses"] if e["mode"] == "static" else [], link["addresses"])
        self.errors.pop(name, None)

    def _addresses(self, name, want, have):
        want = [str(ipaddress.IPv4Interface(a)) for a in want]
        if sorted(want) == sorted(have):
            return
        # Removing the first address of a network would otherwise take the
        # others in that network with it.
        try:
            with open("/proc/sys/net/ipv4/conf/%s/promote_secondaries" % name, "w") as fh:
                fh.write("1")
        except OSError:
            pass
        for addr in want:
            if addr not in have:
                ok, msg = _run("ip", "addr", "add", addr, "brd", "+", "dev", name)
                if not ok and "exists" not in msg.lower():
                    raise NetworkError("could not set the address %s: %s" % (addr, msg))
        for addr in have:
            if addr not in want:
                _run("ip", "addr", "del", addr, "dev", name)

    def _ensure_pppoe(self, e, links):
        name = e["name"]
        if e["parent"] not in links:
            raise NetworkError("its port %s does not exist" % e["parent"])
        if not links[e["parent"]]["up"]:
            _run("ip", "link", "set", "dev", e["parent"], "up")
        plugin = pppoe_plugin()
        if not plugin:
            raise NetworkError("the PPPoE client (ppp) is not installed")
        password = self._read_json(self._p_secrets, {}).get(name, "")
        if not password:
            raise NetworkError("no password has been entered for this connection")
        path = os.path.join(self.dir, "%s.ppp" % name)
        text = pppd_options(e, password, plugin, os.path.join(self.dir, "ppp-up"), os.path.join(self.dir, "ppp-down"))
        try:
            with open(path) as fh:
                same = fh.read() == text
        except OSError:
            same = False
        if not same:
            self._write(path, text, 0o600)
        client = self.clients.get(name)
        if client and client.alive() and same:
            pass
        else:
            self.leases.pop(name, None)
            self._client(name, "pppoe", text, ["pppd", "file", path], force=not same)
        if name in self.leases:
            self.errors.pop(name, None)
            return
        said = " ".join(self.clients[name].lines).lower() if name in self.clients else ""
        if "authentication failed" in said or "auth failed" in said:
            raise NetworkError("the provider refused the user name or password")
        if time.time() - self.clients[name].started > 20:
            if "timeout waiting for pado" in said or "unable to complete pppoe discovery" in said:
                raise NetworkError("no PPPoE answer from the provider on port %s; check the cable and the port" % e["parent"])
            raise NetworkError("not connected yet")
        self.errors.pop(name, None)

    def _client(self, name, kind, key, argv, force=False):
        client = self.clients.get(name)
        if client and client.key == key and client.kind == kind and not force:
            if client.alive():
                return
            if time.time() < client.retry_at:
                return
            client.fails += 1
            client.retry_at = time.time() + min(60, 2 ** client.fails)
            client.argv = argv
            client.start()
            return
        if client:
            client.stop()
        client = self.clients[name] = Client(kind, key, argv)
        client.retry_at = time.time() + 2
        client.start()

    def _lease(self, name):
        lease = self.leases.get(name)
        if lease and lease.get("expires") and lease["expires"] < time.time():
            self._drop(name)
            return None
        return lease

    def _drop(self, name):
        """Forget a lease that is over and take its address off the port."""
        lease = self.leases.pop(name, None)
        if lease and lease.get("prefix"):
            _run("ip", "addr", "del", "%s/%s" % (lease["ip"], lease["prefix"]), "dev", name)

    # -- routes ----------------------------------------------------------------
    def _sync_routes(self):
        for name in list(self.leases):
            self._lease(name)
        want = {_route_key(r): r for r in wanted_routes(self.cfg, self.leases)}
        have = {_route_key(r): r for r in live_routes() if r["ours"]}
        for key, r in have.items():
            w = want.get(key)
            if not w or (w["gateway"], w["interface"] or r["interface"]) != (r["gateway"], r["interface"]):
                _run("ip", "route", "del", r["destination"], "metric", str(r["metric"]), "proto", ROUTE_PROTO)
        errors = {}
        for key, r in want.items():
            h = have.get(key)
            if h and (r["gateway"], r["interface"] or h["interface"]) == (h["gateway"], h["interface"]):
                continue
            cmd = ["ip", "route", "replace", r["destination"]]
            if r["gateway"]:
                cmd += ["via", r["gateway"]]
            if r["interface"]:
                cmd += ["dev", r["interface"]]
            cmd += ["metric", str(r["metric"]), "proto", ROUTE_PROTO]
            ok, msg = _run(*cmd)
            if not ok:
                errors["%s %d" % key] = ("its gateway cannot be reached from any interface yet"
                                         if "nexthop" in msg.lower() or "unreachable" in msg.lower() else msg)
        self.route_errors = errors

    # -- the firewall's own DNS servers ---------------------------------------
    def dns_servers(self):
        """(interface, servers) the firewall itself should use, or (None, [])."""
        cfg = self.cfg
        if cfg is None:
            return None, []
        best = None
        for e in entries(cfg):
            lease = self.leases.get(e["name"])
            internet = (e["type"] == "pppoe" or e["mode"] == "dhcp") and e["default_route"] or \
                (e["type"] != "pppoe" and e["mode"] == "static" and e["gateway"])
            if not internet:
                continue
            servers = (lease or {}).get("dns") or []
            rank = (0 if lease or e.get("gateway") else 1, e["metric"])
            if best is None or rank < best[0]:
                best = (rank, e["name"], servers)
        if best is None:
            return None, []
        return best[1], best[2] or list(cfg["dns"]["upstream"])

    def _sync_dns(self):
        iface, servers = self.dns_servers()
        if not iface or not servers or self._dns_done == (iface, servers):
            return
        if shutil.which("resolvectl") and os.path.isdir("/run/systemd/resolve"):
            if os.path.isdir("/sys/class/net/%s" % iface) and _run("resolvectl", "dns", iface, *servers)[0]:
                _run("resolvectl", "domain", iface, "~.")
                self._dns_done = (iface, servers)
            return
        if os.path.islink(self.resolv):
            return  # something else owns it
        try:
            self._write(self.resolv, "# Written by the firewall manager from the internet connection %s.\n%s"
                        % (iface, "".join("nameserver %s\n" % s for s in servers)), 0o644)
            self._dns_done = (iface, servers)
        except OSError:
            pass

    # -- the watcher: client reports, restarts, self-healing -------------------
    def _events(self):
        try:
            size = os.path.getsize(self._p_events)
            if size < self._offset:
                self._offset = 0
            if size == self._offset:
                return []
            with open(self._p_events, "rb") as fh:
                fh.seek(self._offset)
                chunk = fh.read()
            chunk = chunk[:chunk.rfind(b"\n") + 1]
            self._offset += len(chunk)
            if self._offset > 256 * 1024 and os.path.getsize(self._p_events) == self._offset:
                os.truncate(self._p_events, 0)
                self._offset = 0
            return [e for e in map(parse_event, chunk.decode("utf-8", "replace").splitlines()) if e]
        except OSError:
            return []

    def _handle(self, ev):
        """Take in one report from a client.  Returns True if anything changed."""
        name = ev["name"]
        entry = next((e for e in entries(self.cfg) if e["name"] == name), None)
        if not entry:
            return False
        old = self.leases.get(name)
        if ev["event"] in ("bound", "renew") and entry["type"] != "pppoe" and entry["mode"] == "dhcp":
            new = {"ip": ev["ip"], "prefix": ev["prefix"], "router": (ev["router"] or [""])[0], "dns": ev["dns"],
                   "expires": int(time.time()) + (ev["lease"] or 3600), "since": (old or {}).get("since") or int(time.time())}
            if old and old["ip"] != new["ip"]:
                new["since"] = int(time.time())
            self.leases[name] = new
            return not old or any(old.get(k) != new[k] for k in ("ip", "prefix", "router", "dns"))
        if ev["event"] == "nak" and old:
            # The server says the address is no longer ours.
            self._drop(name)
            return True
        if ev["event"] == "up" and entry["type"] == "pppoe":
            self.leases[name] = {"ip": ev["ip"], "prefix": 0, "router": ev["peer"], "dns": ev["dns"], "expires": 0,
                                 "since": int(time.time())}
            self._dns_done = None
            return True
        if ev["event"] == "down" and entry["type"] == "pppoe" and old:
            del self.leases[name]
            return True
        # "deconfig" and "leasefail": the address stays until its lease runs
        # out, so a restart of the client does not cut the connection.
        return False

    def tick(self):
        """One pass of the watcher; also called directly by tests."""
        with self.lock:
            if self.cfg is None:
                return
            changed = False
            for ev in self._events():
                changed = self._handle(ev) or changed
            now = time.time()
            # Often while something is wrong or was just changed, otherwise
            # a slow look to put back what others removed.
            due = changed or now < self.heal_until or now - self.last_pass >= (3 if self.errors else 20)
            if not due:
                # A client that died, or one that has been silent for long
                # enough to be worth an error message.
                due = any(not c.alive() and now >= c.retry_at for c in self.clients.values()) or \
                    any(n not in self.leases and n not in self.errors and now - c.started > 15
                        for n, c in self.clients.items())
            if due:
                self._converge()
                self._sync_dns()
            if changed:
                self._save()

    def _watch(self):
        while True:
            time.sleep(1)
            try:
                self.tick()
            except Exception:  # the watcher must survive anything
                pass

    def stop(self):
        """Stop the clients.  Addresses and routes stay as they are."""
        with self.lock:
            self.cfg = None
            for client in self.clients.values():
                client.stop()
            self.clients = {}
            try:
                self._write(self._p_pids, "{}")
            except OSError:
                pass

    # -- what the interface shows ----------------------------------------------
    def os_manager(self):
        for unit, label in (("NetworkManager", "NetworkManager"), ("systemd-networkd", "systemd-networkd")):
            if _run("systemctl", "is-active", "--quiet", unit)[0]:
                return label
        return ""

    def status(self, cfg):
        with self.lock:
            return build_status(cfg, self.leases, self.errors, self.route_errors,
                                {n: c.alive() for n, c in self.clients.items()},
                                {e["name"]: self.has_secret(e["name"]) for e in cfg["network"]["interfaces"]
                                 if e["type"] == "pppoe"},
                                self.dns_servers()[1], self.os_manager())


def build_status(cfg, leases, errors, route_errors, clients, secrets, dns, os_manager):
    configured = {e["name"]: e for e in cfg["network"]["interfaces"]}
    zone_of = {i: z["name"] for z in cfg["zones"] for i in z["interfaces"]}
    rows = []
    seen = set()
    for link in live_links():
        entry = configured.get(link["name"])
        seen.add(link["name"])
        rows.append(dict(link, present=True, managed=bool(entry and entry["enabled"]), zone=zone_of.get(link["name"], ""),
                         lease=leases.get(link["name"]), error=errors.get(link["name"], ""),
                         client=clients.get(link["name"]), has_password=secrets.get(link["name"])))
    for name, entry in configured.items():
        if name in seen:
            continue
        rows.append({"name": name, "kind": entry["type"], "up": False, "carrier": False, "mac": "", "mtu": 0,
                     "parent": entry["parent"], "vlan": entry["vlan"], "addresses": [], "dynamic": False,
                     "present": False, "managed": entry["enabled"], "zone": zone_of.get(name, ""),
                     "lease": leases.get(name), "error": errors.get(name, ""), "client": clients.get(name),
                     "has_password": secrets.get(name)})
    return {
        "interfaces": rows,
        "routes": live_routes(),
        "route_errors": route_errors,
        "dns": dns,
        "os_manager": os_manager,
        "tools": {"dhcp": bool(dhcp_client()), "pppoe": bool(pppoe_plugin())},
    }


class NoNetwork:
    """Stand-in for dry-run mode: shows the machine, changes nothing."""

    live = False

    def __init__(self):
        self.secrets = {}

    def set_secret(self, name, password):
        if password:
            self.secrets[name] = True
        else:
            self.secrets.pop(name, None)

    def has_secret(self, name):
        return name in self.secrets

    def check(self, cfg):
        pass

    def apply(self, cfg):
        pass

    def stop(self):
        pass

    def status(self, cfg):
        return build_status(cfg, {}, {}, {}, {}, {e["name"]: self.has_secret(e["name"])
                                                  for e in cfg["network"]["interfaces"] if e["type"] == "pppoe"},
                            [], "")
