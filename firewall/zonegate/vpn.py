"""Remote-access VPN (WireGuard).

The firewall keeps its own private key in the data directory, never in the
configuration.  A user's private key is generated once, handed out as a
client profile (text and QR code) and not stored: the configuration only
ever holds public keys.
"""

import base64
import ipaddress
import json
import os
import shutil
import subprocess
import time

P = 2 ** 255 - 19


def x25519(scalar, point=b"\x09" + bytes(31)):
    """RFC 7748 scalar multiplication; used only when the wg tool is absent."""
    k = bytearray(scalar)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    k = int.from_bytes(k, "little")
    u = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        da, cb = (x3 - z3) * a % P, (x3 + z3) * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def public_from_private(private_b64):
    if shutil.which("wg"):
        proc = subprocess.run(["wg", "pubkey"], input=private_b64 + "\n", capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            return proc.stdout.strip()
    return base64.b64encode(x25519(base64.b64decode(private_b64))).decode()


def generate_keypair():
    """Return (private, public), both base64."""
    private = None
    if shutil.which("wg"):
        proc = subprocess.run(["wg", "genkey"], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            private = proc.stdout.strip()
    if private is None:
        raw = bytearray(os.urandom(32))
        raw[0] &= 248
        raw[31] = (raw[31] & 127) | 64
        private = base64.b64encode(bytes(raw)).decode()
    return private, public_from_private(private)


def next_free_address(vpn):
    """First unused host address in the VPN network, or None when full."""
    iface = ipaddress.IPv4Interface(vpn["address"])
    used = {str(iface.ip)} | {p["address"] for p in vpn["peers"]}
    for host in iface.network.hosts():
        if str(host) not in used:
            return str(host)
    return None


def client_profile(vpn, server_public, private, address):
    lines = ["[Interface]", "PrivateKey = %s" % private, "Address = %s/32" % address]
    if vpn["client_dns"]:
        lines.append("DNS = %s" % vpn["client_dns"])
    lines += [
        "",
        "[Peer]",
        "PublicKey = %s" % server_public,
        "Endpoint = %s:%d" % (vpn["endpoint"] or "YOUR-PUBLIC-ADDRESS", vpn["port"]),
        "AllowedIPs = %s" % ", ".join(vpn["client_routes"]),
        "PersistentKeepalive = 25",
    ]
    return "\n".join(lines) + "\n"


def qr_svg(text):
    """SVG QR code of text (needs the qrencode tool), or '' if unavailable."""
    if not shutil.which("qrencode"):
        return ""
    proc = subprocess.run(["qrencode", "-t", "SVG", "-m", "2", "-o", "-"], input=text, capture_output=True, text=True, timeout=10)
    return proc.stdout if proc.returncode == 0 else ""


class WireGuardError(Exception):
    pass


def _run(*cmd, data=None):
    try:
        proc = subprocess.run(list(cmd), input=data, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return proc.returncode == 0, (proc.stderr or proc.stdout).strip()


class WireGuard:
    def __init__(self, data_dir, live=True):
        self.key_path = os.path.join(data_dir, "wg-private.key")
        self.state_path = os.path.join(data_dir, "wg-state.json")
        self.conf_path = os.path.join(data_dir, "wg.conf")
        self.live = live

    def private_key(self):
        try:
            with open(self.key_path) as fh:
                return fh.read().strip()
        except OSError:
            private, _ = generate_keypair()
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(private + "\n")
            return private

    def public_key(self):
        return public_from_private(self.private_key())

    def _previous(self):
        try:
            with open(self.state_path) as fh:
                return json.load(fh).get("interface", "")
        except (OSError, ValueError):
            return ""

    def check(self, cfg):
        if self.live and cfg["vpn"]["enabled"] and not shutil.which("wg"):
            raise WireGuardError("the VPN needs the 'wireguard-tools' package, which is not installed")

    def apply(self, cfg):
        if not self.live:
            return
        vpn = cfg["vpn"]
        previous = self._previous()
        if previous and (not vpn["enabled"] or previous != vpn["interface"]):
            _run("ip", "link", "del", "dev", previous)
        if not vpn["enabled"]:
            if previous:
                os.remove(self.state_path)
            return
        name = vpn["interface"]
        if not _run("ip", "link", "show", "dev", name)[0]:
            ok, msg = _run("ip", "link", "add", "dev", name, "type", "wireguard")
            if not ok:
                # Kernel without WireGuard: fall back to the userspace implementation.
                if not shutil.which("wireguard-go"):
                    raise WireGuardError("this kernel has no WireGuard support and wireguard-go is not installed (%s)" % msg)
                ok, msg = _run("wireguard-go", name)
                if not ok:
                    raise WireGuardError("could not create the VPN interface: %s" % msg)
                for _ in range(20):
                    if _run("ip", "link", "show", "dev", name)[0]:
                        break
                    time.sleep(0.1)
        with open(self.state_path, "w") as fh:
            json.dump({"interface": name}, fh)

        lines = ["[Interface]", "PrivateKey = %s" % self.private_key(), "ListenPort = %d" % vpn["port"]]
        for peer in vpn["peers"]:
            if peer["enabled"]:
                lines += ["", "[Peer]", "PublicKey = %s" % peer["public_key"], "AllowedIPs = %s/32" % peer["address"]]
        fd = os.open(self.conf_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        ok, msg = _run("wg", "syncconf", name, self.conf_path)
        if not ok:
            raise WireGuardError("could not configure the VPN: %s" % msg)
        ok, current = _run("ip", "-j", "-4", "addr", "show", "dev", name)
        have = set()
        try:
            for row in json.loads(current) if ok else []:
                have |= {"%s/%s" % (a["local"], a["prefixlen"]) for a in row.get("addr_info", [])}
        except ValueError:
            pass
        want = str(ipaddress.IPv4Interface(vpn["address"]))
        for extra in have - {want}:
            _run("ip", "addr", "del", extra, "dev", name)
        if want not in have:
            ok, msg = _run("ip", "addr", "add", want, "dev", name)
            if not ok:
                raise WireGuardError("could not set the VPN address: %s" % msg)
        ok, msg = _run("ip", "link", "set", "dev", name, "up")
        if not ok:
            raise WireGuardError("could not bring the VPN interface up: %s" % msg)

    def status(self, cfg):
        """Live state per configured user: last handshake and traffic."""
        vpn = cfg["vpn"]
        live = {}
        if self.live and vpn["enabled"] and shutil.which("wg"):
            ok, out = _run("wg", "show", vpn["interface"], "dump")
            if ok:
                for line in out.splitlines()[1:]:
                    parts = line.split("\t")
                    if len(parts) >= 7:
                        live[parts[0]] = {"endpoint": "" if parts[2] == "(none)" else parts[2],
                                          "handshake": int(parts[4]), "rx": int(parts[5]), "tx": int(parts[6])}
        return [{"name": p["name"], **live.get(p["public_key"], {"endpoint": "", "handshake": 0, "rx": 0, "tx": 0})}
                for p in vpn["peers"]]
