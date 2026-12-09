"""Configuration model: defaults, normalisation, object resolution, validation.

The configuration is one JSON document.  Everything the firewall does is
derived from it, so this module is the single place that decides what a
valid configuration is.
"""

import copy
import datetime
import ipaddress
import re

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,30}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$")
ACTIONS = ("allow", "deny", "reject")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
)
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
COUNTRY_RE = re.compile(r"^[a-z]{2}$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~%!$&'()*+,;=:@/?{}-]*)?$")
DEFAULT_COUNTRY_URL = "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"
FULL_PORTS = [(0, 65535)]
DEFAULT_IPS_URL = "https://rules.emergingthreats.net/open/suricata-{version}/emerging.rules.tar.gz"
DEFAULT_HOME = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
IPS_LEVELS = ("monitor", "critical", "major")
MAX_SID = 4294967295
# The inspection engine tags a connection it wants refused with this packet
# mark; the firewall's own rules then answer it with a reset.  (An engine
# without administrator rights cannot send one itself.)
REFUSE_MARK = 0x40000000
IPS_RULE_RE = re.compile(r"^(alert|drop|reject|pass)\s+\S+\s.+\(.*[;(]\s*sid\s*:\s*\d+\s*;.*\)\s*$")


class ConfigError(ValueError):
    """Raised when a value cannot be interpreted at all."""


def default_config():
    return {
        "system": {
            "hostname": "zonegate",
            "log_default_deny": True,
            "mgmt": {
                "allow_zones": ["any"],
                "allow_sources": ["any"],
                "ssh": True,
                "ping": True,
            },
            "updates": {"auto_check": True, "auto_install": False, "hour": 3},
            "protection": {
                "anti_spoof": True,
                "flood": {"enabled": False, "zones": [], "new_per_second": 100},
            },
        },
        "zones": [],
        "addresses": [],
        "address_groups": [],
        "services": [
            {"name": "http", "protocol": "tcp", "ports": "80"},
            {"name": "https", "protocol": "tcp", "ports": "443"},
            {"name": "ssh", "protocol": "tcp", "ports": "22"},
            {"name": "dns-udp", "protocol": "udp", "ports": "53"},
            {"name": "dns-tcp", "protocol": "tcp", "ports": "53"},
            {"name": "ntp", "protocol": "udp", "ports": "123"},
            {"name": "rdp", "protocol": "tcp", "ports": "3389"},
            {"name": "ping", "protocol": "icmp", "ports": ""},
        ],
        "schedules": [],
        "applications": [],
        "users": [],
        "identity": {"portal": {"enabled": False, "zones": [], "hours": 12}},
        "security_rules": [],
        "nat_rules": [],
        "dhcp": [],
        "dns": {
            "enabled": False,
            "zones": [],
            "upstream": ["1.1.1.1", "9.9.9.9"],
            "records": [],
            "filter": {"enabled": False, "block": [], "allow": [], "block_apps": [], "feeds": []},
        },
        "blocklist": {
            "enabled": False,
            "log": True,
            "block": [],
            "allow": [],
            "countries": [],
            "country_url": DEFAULT_COUNTRY_URL,
            "feeds": [],
        },
        "ips": {
            "enabled": False,
            "level": "monitor",          # monitor | critical | major
            "zones": [],                 # empty: everything that passes through the firewall
            "on_failure": "allow",       # what happens to traffic while the engine is not running
            "informational": False,      # also load and report low-value signatures
            "home": list(DEFAULT_HOME),  # the networks being protected
            "rules_url": DEFAULT_IPS_URL,
            "ignore": [],                # signatures never reported or blocked: [{sid, note}]
            "block": [],                 # signatures always blocked: [{sid, note}]
            "custom": "",                # the administrator's own signatures, one per line
        },
        "vpn": {
            "enabled": False,
            "interface": "wg0",
            "port": 51820,
            "address": "10.99.0.1/24",
            "endpoint": "",
            "client_dns": "",
            "client_routes": ["0.0.0.0/0"],
            "peers": [],
        },
        # Interfaces listed here are configured by the firewall manager;
        # all others are left to the operating system.
        "network": {"interfaces": [], "routes": []},
    }


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _feeds(value):
    rows = value if isinstance(value, list) else []
    return [
        {
            "name": str(f.get("name", "")).strip(),
            "url": str(f.get("url", "")).strip(),
            "enabled": bool(f.get("enabled", True)),
        }
        for f in rows if isinstance(f, dict)
    ]


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


def normalize(cfg):
    """Return a copy of cfg with every expected key present and typed.

    Unknown keys are dropped so that a config always round-trips to the same
    shape regardless of what a client sent.
    """
    if not isinstance(cfg, dict):
        raise ConfigError("configuration must be a JSON object")
    base = default_config()
    out = {}

    system = cfg.get("system") if isinstance(cfg.get("system"), dict) else {}
    mgmt = system.get("mgmt") if isinstance(system.get("mgmt"), dict) else {}
    updates = system.get("updates") if isinstance(system.get("updates"), dict) else {}
    prot = system.get("protection") if isinstance(system.get("protection"), dict) else {}
    flood = prot.get("flood") if isinstance(prot.get("flood"), dict) else {}
    out["system"] = {
        "hostname": str(system.get("hostname", base["system"]["hostname"]))[:63],
        "log_default_deny": bool(system.get("log_default_deny", True)),
        "mgmt": {
            "allow_zones": _as_list(mgmt.get("allow_zones", ["any"])) or ["any"],
            "allow_sources": _as_list(mgmt.get("allow_sources", ["any"])) or ["any"],
            "ssh": bool(mgmt.get("ssh", True)),
            "ping": bool(mgmt.get("ping", True)),
        },
        "updates": {
            "auto_check": bool(updates.get("auto_check", True)),
            "auto_install": bool(updates.get("auto_install", False)),
            "hour": min(23, max(0, _int(updates.get("hour", 3), 3))),
        },
        "protection": {
            "anti_spoof": bool(prot.get("anti_spoof", True)),
            "flood": {
                "enabled": bool(flood.get("enabled", False)),
                "zones": _as_list(flood.get("zones")),
                "new_per_second": _int(flood.get("new_per_second", 100), 100),
            },
        },
    }

    def rows(key):
        value = cfg.get(key, base[key] if key == "services" else [])
        return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []

    out["zones"] = [
        {
            "name": str(z.get("name", "")).strip(),
            "interfaces": _as_list(z.get("interfaces")),
            "description": str(z.get("description", ""))[:200],
        }
        for z in rows("zones")
    ]
    out["addresses"] = [
        {
            "name": str(a.get("name", "")).strip(),
            "value": str(a.get("value", "")).strip(),
            "description": str(a.get("description", ""))[:200],
        }
        for a in rows("addresses")
    ]
    out["address_groups"] = [
        {
            "name": str(g.get("name", "")).strip(),
            "members": _as_list(g.get("members")),
            "description": str(g.get("description", ""))[:200],
        }
        for g in rows("address_groups")
    ]
    out["services"] = [
        {
            "name": str(s.get("name", "")).strip(),
            "protocol": str(s.get("protocol", "tcp")).strip().lower(),
            "ports": str(s.get("ports", "")).strip(),
            "description": str(s.get("description", ""))[:200],
        }
        for s in rows("services")
    ]
    out["schedules"] = [
        {
            "name": str(s.get("name", "")).strip(),
            "days": [d.lower()[:3] for d in _as_list(s.get("days"))],
            "start": str(s.get("start", "")).strip(),
            "end": str(s.get("end", "")).strip(),
            "description": str(s.get("description", ""))[:200],
        }
        for s in rows("schedules")
    ]
    out["applications"] = [
        {
            "name": str(a.get("name", "")).strip(),
            "domains": [d.lower().strip(".") for d in _as_list(a.get("domains"))],
            "description": str(a.get("description", ""))[:200],
        }
        for a in rows("applications")
    ]
    out["users"] = [
        {
            "name": str(u.get("name", "")).strip().lower(),
            "groups": [g.lower() for g in _as_list(u.get("groups"))],
            "addresses": _as_list(u.get("addresses")),
            "enabled": bool(u.get("enabled", True)),
            "description": str(u.get("description", ""))[:200],
        }
        for u in rows("users")
    ]
    ident = cfg.get("identity") if isinstance(cfg.get("identity"), dict) else {}
    portal = ident.get("portal") if isinstance(ident.get("portal"), dict) else {}
    out["identity"] = {
        "portal": {
            "enabled": bool(portal.get("enabled", False)),
            "zones": _as_list(portal.get("zones")),
            "hours": _int(portal.get("hours", 12), 12),
        }
    }
    out["security_rules"] = [
        {
            "name": str(r.get("name", "")).strip(),
            "from": _as_list(r.get("from", ["any"])) or ["any"],
            "to": _as_list(r.get("to", ["any"])) or ["any"],
            "source": _as_list(r.get("source", ["any"])) or ["any"],
            "destination": _as_list(r.get("destination", ["any"])) or ["any"],
            "service": _as_list(r.get("service", ["any"])) or ["any"],
            "users": [u.lower() for u in _as_list(r.get("users", ["any"]))] or ["any"],
            "applications": _as_list(r.get("applications", ["any"])) or ["any"],
            "schedule": str(r.get("schedule", "") or "").strip(),
            "expires": str(r.get("expires", "") or "").strip(),
            "action": str(r.get("action", "deny")).strip().lower(),
            "log": bool(r.get("log", True)),
            "enabled": bool(r.get("enabled", True)),
            "description": str(r.get("description", ""))[:200],
        }
        for r in rows("security_rules")
    ]
    nat = []
    for r in rows("nat_rules"):
        tr = r.get("translation") if isinstance(r.get("translation"), dict) else {}
        kind = str(r.get("type", "source")).strip().lower()
        port = tr.get("port")
        nat.append(
            {
                "name": str(r.get("name", "")).strip(),
                "type": kind,
                "from": _as_list(r.get("from", ["any"])) or ["any"],
                "to": _as_list(r.get("to", ["any"])) or ["any"],
                "source": _as_list(r.get("source", ["any"])) or ["any"],
                "destination": _as_list(r.get("destination", ["any"])) or ["any"],
                "service": _as_list(r.get("service", ["any"])) or ["any"],
                "translation": {
                    "mode": str(
                        tr.get("mode", "interface" if kind == "source" else "static")
                    ).strip().lower(),
                    "address": str(tr.get("address", "") or "").strip(),
                    "port": int(port) if str(port or "").strip().isdigit() else None,
                },
                "enabled": bool(r.get("enabled", True)),
                "description": str(r.get("description", ""))[:200],
            }
        )
    out["nat_rules"] = nat

    out["dhcp"] = [
        {
            "interface": str(d.get("interface", "")).strip(),
            "enabled": bool(d.get("enabled", True)),
            "start": str(d.get("start", "")).strip(),
            "end": str(d.get("end", "")).strip(),
            "lease_hours": _int(d.get("lease_hours"), 12),
            "gateway": str(d.get("gateway", "") or "").strip(),
            "dns": _as_list(d.get("dns")),
            "domain": str(d.get("domain", "") or "").strip().lower(),
            "reservations": [
                {
                    "name": str(r.get("name", "")).strip().lower(),
                    "mac": str(r.get("mac", "")).strip().lower().replace("-", ":"),
                    "ip": str(r.get("ip", "")).strip(),
                }
                for r in (d.get("reservations") if isinstance(d.get("reservations"), list) else [])
                if isinstance(r, dict)
            ],
        }
        for d in rows("dhcp")
    ]

    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    flt = dns.get("filter") if isinstance(dns.get("filter"), dict) else {}
    out["dns"] = {
        "enabled": bool(dns.get("enabled", False)),
        "zones": _as_list(dns.get("zones")),
        "upstream": _as_list(dns.get("upstream", base["dns"]["upstream"])),
        "records": [
            {"name": str(r.get("name", "")).strip().lower(), "ip": str(r.get("ip", "")).strip()}
            for r in (dns.get("records") if isinstance(dns.get("records"), list) else [])
            if isinstance(r, dict)
        ],
        "filter": {
            "enabled": bool(flt.get("enabled", False)),
            "block": [d.lower() for d in _as_list(flt.get("block"))],
            "allow": [d.lower() for d in _as_list(flt.get("allow"))],
            "block_apps": _as_list(flt.get("block_apps")),
            "feeds": _feeds(flt.get("feeds")),
        },
    }

    bl = cfg.get("blocklist") if isinstance(cfg.get("blocklist"), dict) else {}
    out["blocklist"] = {
        "enabled": bool(bl.get("enabled", False)),
        "log": bool(bl.get("log", True)),
        "block": _as_list(bl.get("block")),
        "allow": _as_list(bl.get("allow")),
        "countries": sorted({c.lower() for c in _as_list(bl.get("countries"))}),
        "country_url": str(bl.get("country_url") or DEFAULT_COUNTRY_URL).strip(),
        "feeds": _feeds(bl.get("feeds")),
    }

    ips = cfg.get("ips") if isinstance(cfg.get("ips"), dict) else {}

    def sids(key):
        rows_ = ips.get(key) if isinstance(ips.get(key), list) else []
        return [{"sid": _int(r.get("sid"), 0), "note": str(r.get("note", "") or "").strip()[:120]}
                for r in rows_ if isinstance(r, dict)]

    out["ips"] = {
        "enabled": bool(ips.get("enabled", False)),
        "level": str(ips.get("level", "monitor")).strip() or "monitor",
        "zones": _as_list(ips.get("zones")),
        "on_failure": str(ips.get("on_failure", "allow")).strip() or "allow",
        "informational": bool(ips.get("informational", False)),
        "home": _as_list(ips.get("home", list(DEFAULT_HOME))) or list(DEFAULT_HOME),
        "rules_url": str(ips.get("rules_url", DEFAULT_IPS_URL) or "").strip(),
        "ignore": sids("ignore"),
        "block": sids("block"),
        "custom": "\n".join(l.rstrip() for l in str(ips.get("custom", "") or "").replace("\r", "").split("\n")).strip(),
    }

    vpn = cfg.get("vpn") if isinstance(cfg.get("vpn"), dict) else {}
    out["vpn"] = {
        "enabled": bool(vpn.get("enabled", False)),
        "interface": str(vpn.get("interface", "wg0")).strip() or "wg0",
        "port": _int(vpn.get("port"), 51820),
        "address": str(vpn.get("address", "10.99.0.1/24")).strip(),
        "endpoint": str(vpn.get("endpoint", "") or "").strip(),
        "client_dns": str(vpn.get("client_dns", "") or "").strip(),
        "client_routes": _as_list(vpn.get("client_routes", ["0.0.0.0/0"])) or ["0.0.0.0/0"],
        "peers": [
            {
                "name": str(p.get("name", "")).strip(),
                "public_key": str(p.get("public_key", "")).strip(),
                "address": str(p.get("address", "")).strip(),
                "enabled": bool(p.get("enabled", True)),
            }
            for p in (vpn.get("peers") if isinstance(vpn.get("peers"), list) else [])
            if isinstance(p, dict)
        ],
    }

    net = cfg.get("network") if isinstance(cfg.get("network"), dict) else {}
    ifaces = []
    for e in (net.get("interfaces") if isinstance(net.get("interfaces"), list) else []):
        if not isinstance(e, dict):
            continue
        kind = str(e.get("type", "ethernet")).strip() or "ethernet"
        mode = "none" if kind == "pppoe" else (str(e.get("mode", "static")).strip() or "static")
        ifaces.append({
            "name": str(e.get("name", "")).strip(),
            "type": kind,
            "enabled": bool(e.get("enabled", True)),
            "parent": "" if kind == "ethernet" else str(e.get("parent", "") or "").strip(),
            "vlan": _int(e.get("vlan"), 0) if kind == "vlan" else 0,
            "mode": mode,
            # Settings that do not apply to the chosen mode are dropped, so a
            # leftover gateway can never come back to life unnoticed.
            "addresses": _as_list(e.get("addresses")) if mode == "static" else [],
            "gateway": str(e.get("gateway", "") or "").strip() if mode == "static" else "",
            "default_route": bool(e.get("default_route", True)) if (mode == "dhcp" or kind == "pppoe") else False,
            "metric": _int(e.get("metric"), 0),
            "mtu": _int(e.get("mtu"), 0),
            "username": str(e.get("username", "") or "").strip() if kind == "pppoe" else "",
            "description": str(e.get("description", "") or "").strip()[:120],
        })
    out["network"] = {
        "interfaces": ifaces,
        "routes": [
            {
                "destination": str(r.get("destination", "")).strip(),
                "gateway": str(r.get("gateway", "") or "").strip(),
                "interface": str(r.get("interface", "") or "").strip(),
                "metric": _int(r.get("metric"), 0),
                "enabled": bool(r.get("enabled", True)),
                "description": str(r.get("description", "") or "").strip()[:120],
            }
            for r in (net.get("routes") if isinstance(net.get("routes"), list) else [])
            if isinstance(r, dict)
        ],
    }
    return out


# --------------------------------------------------------------------------
# Address and port arithmetic.  Everything is reduced to merged integer
# ranges, which makes "does A cover B" and set emission trivial.
# --------------------------------------------------------------------------

def parse_address(text):
    """'10.0.0.1', '10.0.0.0/24' or '10.0.0.1-10.0.0.9' -> (lo, hi) ints."""
    text = str(text).strip()
    try:
        if "-" in text:
            a, b = text.split("-", 1)
            lo = int(ipaddress.IPv4Address(a.strip()))
            hi = int(ipaddress.IPv4Address(b.strip()))
            if lo > hi:
                raise ConfigError("range start is after range end: %s" % text)
            return lo, hi
        if "/" in text:
            net = ipaddress.IPv4Network(text, strict=False)
            return int(net.network_address), int(net.broadcast_address)
        ip = int(ipaddress.IPv4Address(text))
        return ip, ip
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        if isinstance(exc, ConfigError):
            raise
        raise ConfigError("not an IPv4 address, network or range: %s" % text)


def parse_ports(text):
    """'80,443,8000-8100' or 'any' -> merged list of (lo, hi)."""
    text = str(text).strip().lower()
    if text in ("", "any", "all"):
        return list(FULL_PORTS)
    out = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                lo, hi = int(a), int(b)
            else:
                lo = hi = int(part)
        except ValueError:
            raise ConfigError("not a port or port range: %s" % part)
        if not (0 <= lo <= hi <= 65535):
            raise ConfigError("port out of range: %s" % part)
        out.append((lo, hi))
    if not out:
        raise ConfigError("no ports given")
    return merge_ranges(out)


def merge_ranges(ranges):
    merged = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def ranges_cover(a, b):
    """True when every range in b lies inside some range of a (both merged)."""
    return all(any(lo >= alo and hi <= ahi for alo, ahi in a) for lo, hi in b)


def in_ranges(value, ranges):
    return any(lo <= value <= hi for lo, hi in ranges)


def subtract_ranges(ranges, holes):
    """Remove every address in holes from ranges (both merged lists)."""
    out = []
    for lo, hi in ranges:
        pieces = [(lo, hi)]
        for hlo, hhi in holes:
            nxt = []
            for plo, phi in pieces:
                if hhi < plo or hlo > phi:
                    nxt.append((plo, phi))
                    continue
                if hlo > plo:
                    nxt.append((plo, hlo - 1))
                if hhi < phi:
                    nxt.append((hhi + 1, phi))
            pieces = nxt
        out.extend(pieces)
    return out


def single_ip(text):
    """True when text is exactly one IPv4 address."""
    try:
        ipaddress.IPv4Address(str(text).strip())
        return True
    except ipaddress.AddressValueError:
        return False


def address_elements(ranges):
    """Merged integer ranges -> nftables set elements."""
    out = []
    for lo, hi in ranges:
        a, b = ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi)
        if lo == hi:
            out.append(str(a))
            continue
        nets = list(ipaddress.summarize_address_range(a, b))
        out.append(str(nets[0]) if len(nets) == 1 else "%s-%s" % (a, b))
    return out


class Resolver:
    """Turns the names used in rules into concrete interfaces, ranges, ports."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.zones = {z["name"]: z for z in cfg["zones"]}
        self.addr = {a["name"]: a for a in cfg["addresses"]}
        self.groups = {g["name"]: g for g in cfg["address_groups"]}
        self.svc = {s["name"]: s for s in cfg["services"]}

    # -- zones --------------------------------------------------------------
    def zone_ifaces(self, names):
        """Interfaces of the named zones; 'any' means every zoned interface."""
        if "any" in names:
            names = list(self.zones)
        seen, out = set(), []
        for name in names:
            zone = self.zones.get(name)
            if zone is None:
                raise ConfigError("unknown zone: %s" % name)
            for iface in zone["interfaces"]:
                if iface not in seen:
                    seen.add(iface)
                    out.append(iface)
        return out

    def zone_set(self, names):
        """None for 'any', else the set of zone names."""
        return None if "any" in names else set(names)

    # -- addresses ----------------------------------------------------------
    def _addr_ranges(self, item, stack):
        if item in self.addr:
            return [parse_address(self.addr[item]["value"])]
        if item in self.groups:
            if item in stack:
                raise ConfigError("address group loop through %s" % item)
            out = []
            for member in self.groups[item]["members"]:
                out.extend(self._addr_ranges(member, stack + [item]))
            return out
        if NAME_RE.match(item) and not re.match(r"^[0-9./-]+$", item):
            raise ConfigError("unknown address object: %s" % item)
        return [parse_address(item)]

    def addresses(self, items):
        """None for 'any', else merged (lo, hi) ranges."""
        if "any" in items:
            return None
        out = []
        for item in items:
            out.extend(self._addr_ranges(item, []))
        return merge_ranges(out)

    # -- services -----------------------------------------------------------
    def _svc_one(self, item):
        if item in self.svc:
            svc = self.svc[item]
            proto, ports = svc["protocol"], svc["ports"]
        elif "/" in item:
            proto, ports = item.split("/", 1)
            proto = proto.strip().lower()
        elif item.lower() == "icmp":
            proto, ports = "icmp", ""
        else:
            raise ConfigError("unknown service: %s" % item)
        if proto == "icmp":
            return "icmp", None
        if proto not in ("tcp", "udp"):
            raise ConfigError("unsupported protocol: %s" % proto)
        return proto, parse_ports(ports)

    def services(self, items):
        """None for 'any', else {'tcp': ranges, 'udp': ranges, 'icmp': bool}."""
        if "any" in items:
            return None
        out = {"tcp": [], "udp": [], "icmp": False}
        for item in items:
            proto, ports = self._svc_one(item)
            if proto == "icmp":
                out["icmp"] = True
            else:
                out[proto].extend(ports)
        out["tcp"] = merge_ranges(out["tcp"])
        out["udp"] = merge_ranges(out["udp"])
        return out


def _covers_set(a, b):
    """a, b: None (= any) or sets."""
    if a is None:
        return True
    if b is None:
        return False
    return b <= a


def _covers_ranges(a, b):
    if a is None:
        return True
    if b is None:
        return False
    return ranges_cover(a, b)


def _covers_service(a, b):
    if a is None:
        return True
    if b is None:
        return False
    if b["icmp"] and not a["icmp"]:
        return False
    return ranges_cover(a["tcp"], b["tcp"]) and ranges_cover(a["udp"], b["udp"])


def validate(cfg):
    """Return (errors, warnings); each a list of {'where', 'message'}.

    cfg must already be normalised.  A config with errors is never applied.
    """
    errors, warnings = [], []

    def err(where, message):
        errors.append({"where": where, "message": message})

    def warn(where, message):
        warnings.append({"where": where, "message": message})

    def check_names(section, rows, label, taken=None):
        seen = set(taken or ())
        for row in rows:
            name = row["name"]
            where = "%s '%s'" % (label, name)
            if not NAME_RE.match(name):
                err(where, "name must be 1-31 letters, digits, '.', '_' or '-' and start with a letter or digit")
            elif name == "any":
                err(where, "'any' is reserved")
            elif name in seen:
                err(where, "duplicate name")
            seen.add(name)
        return seen

    check_names("zones", cfg["zones"], "zone")
    taken = check_names("addresses", cfg["addresses"], "address")
    check_names("address_groups", cfg["address_groups"], "address group", taken)
    check_names("services", cfg["services"], "service")
    check_names("security_rules", cfg["security_rules"], "access rule")
    check_names("schedules", cfg["schedules"], "schedule")
    check_names("applications", cfg["applications"], "application")
    people = _validate_library(cfg, err, warn)
    check_names("nat_rules", cfg["nat_rules"], "NAT rule")

    res = Resolver(cfg)

    owner = {}
    for zone in cfg["zones"]:
        for iface in zone["interfaces"]:
            where = "zone '%s'" % zone["name"]
            if not IFACE_RE.match(iface):
                err(where, "invalid interface name: %s" % iface)
            elif iface in owner:
                err(where, "interface %s is already in zone '%s'" % (iface, owner[iface]))
            owner[iface] = zone["name"]

    for addr in cfg["addresses"]:
        try:
            parse_address(addr["value"])
        except ConfigError as exc:
            err("address '%s'" % addr["name"], str(exc))
    for group in cfg["address_groups"]:
        where = "address group '%s'" % group["name"]
        if not group["members"]:
            err(where, "group has no members")
        try:
            res.addresses([group["name"]])
        except ConfigError as exc:
            err(where, str(exc))
    for svc in cfg["services"]:
        where = "service '%s'" % svc["name"]
        if svc["protocol"] not in ("tcp", "udp", "icmp"):
            err(where, "protocol must be tcp, udp or icmp")
        elif svc["protocol"] != "icmp":
            try:
                parse_ports(svc["ports"])
            except ConfigError as exc:
                err(where, str(exc))

    def check_zones(where, names):
        ok = True
        for name in names:
            if name != "any" and name not in res.zones:
                err(where, "unknown zone: %s" % name)
                ok = False
            elif name != "any" and not res.zones[name]["interfaces"]:
                warn(where, "zone '%s' has no interfaces, so this rule cannot match yet" % name)
        return ok

    def resolve(where, fn, items):
        try:
            return True, fn(items)
        except ConfigError as exc:
            err(where, str(exc))
            return False, None

    resolved = []
    for rule in cfg["security_rules"]:
        where = "access rule '%s'" % rule["name"]
        ok = check_zones(where, rule["from"]) & check_zones(where, rule["to"])
        if rule["action"] not in ACTIONS:
            err(where, "action must be allow, deny or reject")
            ok = False
        ok_s, src = resolve(where, res.addresses, rule["source"])
        ok_d, dst = resolve(where, res.addresses, rule["destination"])
        ok_v, svc = resolve(where, res.services, rule["service"])
        narrowed = _validate_rule_extras(cfg, rule, where, people, err, warn)
        if narrowed is None:
            ok = False
        if ok and ok_s and ok_d and ok_v and rule["enabled"]:
            entry = (rule, res.zone_set(rule["from"]), res.zone_set(rule["to"]), src, dst, svc, narrowed)
            for other in resolved:
                if (
                    not other[6]
                    and _covers_set(other[1], entry[1])
                    and _covers_set(other[2], entry[2])
                    and _covers_ranges(other[3], entry[3])
                    and _covers_ranges(other[4], entry[4])
                    and _covers_service(other[5], entry[5])
                ):
                    warn(where, "shadowed by earlier rule '%s' and will never match" % other[0]["name"])
                    break
            resolved.append(entry)
        if rule["enabled"] and rule["action"] == "allow" and "any" in rule["from"] \
                and "any" in rule["to"] and "any" in rule["source"] \
                and "any" in rule["destination"] and "any" in rule["service"] and not narrowed:
            warn(where, "allows everything between all zones")

    for rule in cfg["nat_rules"]:
        where = "NAT rule '%s'" % rule["name"]
        tr = rule["translation"]
        check_zones(where, rule["from"])
        resolve(where, res.addresses, rule["source"])
        ok_d, dst = resolve(where, res.addresses, rule["destination"])
        ok_v, svc = resolve(where, res.services, rule["service"])
        if rule["type"] == "source":
            check_zones(where, rule["to"])
            if tr["mode"] not in ("interface", "static", "none"):
                err(where, "source translation must be interface, static or none")
            if tr["mode"] == "static":
                try:
                    lo, hi = parse_address(tr["address"])
                    if lo != hi:
                        err(where, "translated address must be a single IP")
                except ConfigError as exc:
                    err(where, "translated address: %s" % exc)
        elif rule["type"] == "destination":
            if tr["mode"] not in ("static", "none"):
                err(where, "destination translation must be static or none")
            if ok_d and dst is None:
                err(where, "destination NAT needs a specific original destination address")
            if tr["mode"] == "static":
                try:
                    lo, hi = parse_address(tr["address"])
                    if lo != hi:
                        err(where, "translated address must be a single IP")
                except ConfigError as exc:
                    err(where, "translated address: %s" % exc)
                if tr["port"] is not None:
                    if not (1 <= tr["port"] <= 65535):
                        err(where, "translated port must be 1-65535")
                    if ok_v and (svc is None or svc["icmp"] or (bool(svc["tcp"]) == bool(svc["udp"]))):
                        err(where, "port translation needs a service that is TCP only or UDP only")
        else:
            err(where, "type must be source or destination")

    mgmt = cfg["system"]["mgmt"]
    for name in mgmt["allow_zones"]:
        if name != "any" and name not in res.zones:
            err("management access", "unknown zone: %s" % name)
    resolve("management access", res.addresses, mgmt["allow_sources"])
    if "any" not in mgmt["allow_zones"]:
        try:
            if not res.zone_ifaces(mgmt["allow_zones"]):
                err("management access", "the allowed zones have no interfaces; applying this would lock you out")
        except ConfigError:
            pass
    elif "any" in mgmt["allow_sources"]:
        warn("management access", "the management interface is reachable from every network")

    _validate_services(cfg, res, owner, err, warn)
    return errors, warnings


def _check_feeds(where, feeds, err):
    seen = set()
    for feed in feeds:
        if not NAME_RE.match(feed["name"]):
            err(where, "feed name must be 1-31 letters, digits, '.', '_' or '-'")
        elif feed["name"] in seen:
            err(where, "duplicate feed name: %s" % feed["name"])
        seen.add(feed["name"])
        if not URL_RE.match(feed["url"]):
            err(where, "feed '%s' needs an http:// or https:// address" % feed["name"])


def _validate_services(cfg, res, owner, err, warn):
    """DHCP, DNS, IP blocklist and VPN sections."""
    seen_if = set()
    for scope in cfg["dhcp"]:
        where = "DHCP on '%s'" % scope["interface"]
        if not IFACE_RE.match(scope["interface"]):
            err(where, "invalid interface name")
            continue
        if scope["interface"] in seen_if:
            err(where, "only one DHCP scope per interface")
        seen_if.add(scope["interface"])
        if scope["enabled"] and scope["interface"] not in owner:
            warn(where, "the interface is in no zone, so its clients cannot reach anything")
        if not (single_ip(scope["start"]) and single_ip(scope["end"])):
            err(where, "the address pool needs a first and a last IPv4 address")
        elif parse_address(scope["start"])[0] > parse_address(scope["end"])[0]:
            err(where, "the first pool address is after the last")
        if not (1 <= scope["lease_hours"] <= 8760):
            err(where, "lease time must be 1-8760 hours")
        if scope["gateway"] and not single_ip(scope["gateway"]):
            err(where, "gateway must be an IPv4 address")
        for server in scope["dns"]:
            if not single_ip(server):
                err(where, "DNS server must be an IPv4 address: %s" % server)
        if scope["domain"] and not DOMAIN_RE.match(scope["domain"]):
            err(where, "invalid domain name")
        macs, ips = set(), set()
        for r in scope["reservations"]:
            if not MAC_RE.match(r["mac"]):
                err(where, "reservation needs a MAC address like aa:bb:cc:dd:ee:ff")
            if not single_ip(r["ip"]):
                err(where, "reservation needs an IPv4 address")
            if r["name"] and not DOMAIN_RE.match(r["name"]):
                err(where, "invalid reservation name: %s" % r["name"])
            if r["mac"] in macs or r["ip"] in ips:
                err(where, "duplicate reservation: %s %s" % (r["mac"], r["ip"]))
            macs.add(r["mac"])
            ips.add(r["ip"])

    dns = cfg["dns"]
    for name in dns["zones"]:
        if name not in res.zones:
            err("DNS", "unknown zone: %s" % name)
    for server in dns["upstream"]:
        if not single_ip(server):
            err("DNS", "upstream server must be an IPv4 address: %s" % server)
    if dns["enabled"] and not dns["upstream"]:
        err("DNS", "at least one upstream DNS server is needed")
    if dns["enabled"] and not dns["zones"]:
        warn("DNS", "no zone may use the DNS service yet")
    for record in dns["records"]:
        if not DOMAIN_RE.match(record["name"]) or not single_ip(record["ip"]):
            err("DNS", "local record needs a host name and an IPv4 address: %s" % record["name"])
    for kind in ("block", "allow"):
        for domain in dns["filter"][kind]:
            if not DOMAIN_RE.match(domain):
                err("DNS filter", "not a domain name: %s" % domain)
    _check_feeds("DNS filter", dns["filter"]["feeds"], err)
    if dns["filter"]["enabled"] and not dns["enabled"]:
        warn("DNS filter", "filtering only works when the DNS service is enabled")

    bl = cfg["blocklist"]
    for kind in ("block", "allow"):
        for item in bl[kind]:
            try:
                parse_address(item)
            except ConfigError as exc:
                err("IP blocklist", str(exc))
    for cc in bl["countries"]:
        if not COUNTRY_RE.match(cc):
            err("IP blocklist", "country must be a two-letter code: %s" % cc)
    _check_feeds("IP blocklist", bl["feeds"], err)
    if bl["countries"] and "{cc}" not in bl["country_url"]:
        err("IP blocklist", "the country list address must contain {cc}")
    if bl["countries"] and not URL_RE.match(bl["country_url"]):
        err("IP blocklist", "the country list address must be an http:// or https:// address")

    ips = cfg["ips"]
    where = "Intrusion prevention"
    if ips["level"] not in IPS_LEVELS:
        err(where, "protection level must be one of: %s" % ", ".join(IPS_LEVELS))
    if ips["on_failure"] not in ("allow", "block"):
        err(where, "the setting for when inspection is not running must be 'allow' or 'block'")
    for name in ips["zones"]:
        if name not in res.zones:
            err(where, "unknown zone: %s" % name)
    for net in ips["home"]:
        try:
            ipaddress.IPv4Network(net, strict=False)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            err(where, "protected network must look like 192.168.0.0/16: %s" % net)
    if ips["rules_url"] and not URL_RE.match(ips["rules_url"]):
        err(where, "the signature download address must be an https:// address")
    listed = set()
    for kind, label in (("ignore", "ignored"), ("block", "always-blocked")):
        for entry in ips[kind]:
            if not (1 <= entry["sid"] <= MAX_SID):
                err(where, "%s signature needs a signature number" % label)
            elif entry["sid"] in listed:
                err(where, "signature %d is listed twice" % entry["sid"])
            listed.add(entry["sid"])
    if len(ips["custom"]) > 256 * 1024:
        err(where, "the administrator's own signatures are limited to 256 KB")
    for number, line in enumerate(ips["custom"].split("\n"), 1):
        if line.strip() and not line.lstrip().startswith("#") and not IPS_RULE_RE.match(line.strip()):
            err(where, "own signature on line %d must start with alert, drop, reject or pass and contain sid:<number>;"
                % number)
    _validate_network(cfg, owner, err, warn)

    if ips["enabled"] and ips["on_failure"] == "block":
        warn(where, "all traffic through the firewall stops whenever the inspection engine is not running, "
                    "including the minute it takes to start")
    if ips["enabled"] and not ips["rules_url"] and not ips["custom"]:
        warn(where, "no signature download address is set, so only the self-test is detected")

    vpn = cfg["vpn"]
    if not IFACE_RE.match(vpn["interface"]):
        err("VPN", "invalid interface name")
    if not (1 <= vpn["port"] <= 65535):
        err("VPN", "port must be 1-65535")
    network = None
    try:
        iface = ipaddress.IPv4Interface(vpn["address"])
        network = iface.network
        if network.prefixlen > 30:
            err("VPN", "the VPN network must be /30 or larger")
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
        err("VPN", "address must look like 10.99.0.1/24")
    if vpn["endpoint"] and not (DOMAIN_RE.match(vpn["endpoint"].lower()) or single_ip(vpn["endpoint"])):
        err("VPN", "public address must be a host name or an IPv4 address")
    if vpn["client_dns"] and not single_ip(vpn["client_dns"]):
        err("VPN", "client DNS must be an IPv4 address")
    for route in vpn["client_routes"]:
        try:
            ipaddress.IPv4Network(route, strict=False)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            err("VPN", "client route must be a network like 10.1.0.0/24: %s" % route)
    names, keys, addrs = set(), set(), set()
    for peer in vpn["peers"]:
        where = "VPN user '%s'" % peer["name"]
        if not NAME_RE.match(peer["name"]):
            err(where, "name must be 1-31 letters, digits, '.', '_' or '-'")
        if not WG_KEY_RE.match(peer["public_key"]):
            err(where, "invalid public key")
        if not single_ip(peer["address"]):
            err(where, "address must be an IPv4 address")
        elif network is not None and (
            ipaddress.IPv4Address(peer["address"]) not in network
            or peer["address"] == str(iface.ip)
        ):
            err(where, "address must be inside the VPN network and differ from the firewall's")
        if peer["name"] in names or peer["public_key"] in keys or peer["address"] in addrs:
            err(where, "duplicate name, key or address")
        names.add(peer["name"])
        keys.add(peer["public_key"])
        addrs.add(peer["address"])
    if vpn["enabled"]:
        if vpn["interface"] not in owner:
            warn("VPN", "interface %s is in no zone, so VPN users cannot reach anything" % vpn["interface"])
        if not vpn["endpoint"]:
            warn("VPN", "no public address is set; client profiles will need it filled in by hand")


NET_TYPES = ("ethernet", "vlan", "pppoe")
NET_MODES = ("static", "dhcp", "none")


def _validate_network(cfg, owner, err, warn):
    """Checks for the interfaces and routes the firewall manager configures."""
    net = cfg["network"]
    by_name = {}
    nets = []      # (network, interface name) of every fixed address
    defaults = {}  # metric -> interface holding a default route
    vlans = set()
    for e in net["interfaces"]:
        name = e["name"]
        where = "interface '%s'" % name
        if not IFACE_RE.match(name) or name == "lo":
            err(where, "name must be 1-15 letters, digits, '.', '_' or '-'")
            continue
        if name in by_name:
            err(where, "listed twice")
            continue
        if cfg["vpn"]["enabled"] and name == cfg["vpn"]["interface"]:
            err(where, "this name is used by the VPN")
        by_name[name] = e
        if e["type"] not in NET_TYPES:
            err(where, "type must be ethernet, vlan or pppoe")
            continue
        if e["mode"] not in NET_MODES:
            err(where, "addressing must be static, dhcp or none")
            continue
        if not 0 <= e["metric"] <= 9999:
            err(where, "priority (metric) must be between 0 and 9999")
        if e["mtu"] and not 576 <= e["mtu"] <= (1500 if e["type"] == "pppoe" else 9000):
            err(where, "packet size (MTU) must be between 576 and %d, or 0 to leave it alone"
                % (1500 if e["type"] == "pppoe" else 9000))
        if e["type"] == "pppoe":
            if not e["username"] or len(e["username"]) > 128 or any(ord(c) < 32 for c in e["username"]):
                err(where, "a PPPoE connection needs the user name from your provider")
        if e["mode"] == "static":
            if not e["addresses"]:
                err(where, "a fixed address is needed, for example 192.168.1.1/24")
            mine = []
            for text in e["addresses"]:
                try:
                    addr = ipaddress.IPv4Interface(text)
                    if "/" not in text:
                        raise ValueError
                except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
                    err(where, "an address must look like 192.168.1.1/24: %s" % text)
                    continue
                ip, network = addr.ip, addr.network
                if ip.is_multicast or ip.is_loopback or ip.is_unspecified or network.prefixlen == 0:
                    err(where, "%s cannot be used as an interface address" % text)
                    continue
                if network.prefixlen < 31 and ip in (network.network_address, network.broadcast_address):
                    err(where, "%s is the network or broadcast address of its network, not a usable address" % text)
                    continue
                for other, other_name in nets:
                    if other.overlaps(network) and other_name != name:
                        err(where, "%s overlaps the network on interface '%s'" % (text, other_name))
                mine.append((network, ip))
                nets.append((network, name))
            if e["gateway"]:
                try:
                    gw = ipaddress.IPv4Address(e["gateway"])
                except ipaddress.AddressValueError:
                    err(where, "the gateway must be an address like 192.168.1.254")
                else:
                    if not any(gw in n for n, _ip in mine):
                        err(where, "the gateway %s is not inside this interface's network" % gw)
                    elif any(gw == ip for _n, ip in mine):
                        err(where, "the gateway cannot be the interface's own address")
        has_default = e["enabled"] and ((e["mode"] == "static" and e["gateway"]) or e["default_route"])
        if has_default:
            if e["metric"] in defaults:
                err(where, "has the same priority as the internet connection on '%s'; give one of them a "
                           "higher metric (the lower number is used first)" % defaults[e["metric"]])
            defaults[e["metric"]] = name
    for e in net["interfaces"]:
        name, where = e["name"], "interface '%s'" % e["name"]
        if by_name.get(name) is not e or e["type"] == "ethernet" or e["type"] not in NET_TYPES:
            continue
        parent = by_name.get(e["parent"])
        allowed = ("ethernet",) if e["type"] == "vlan" else ("ethernet", "vlan")
        if not parent or parent["type"] not in allowed:
            err(where, "its port must be one of the interfaces configured on this page")
        elif e["enabled"] and not parent["enabled"]:
            err(where, "its port '%s' is switched off" % e["parent"])
        if e["type"] == "vlan":
            if not 1 <= e["vlan"] <= 4094:
                err(where, "the VLAN number must be between 1 and 4094")
            elif (e["parent"], e["vlan"]) in vlans:
                err(where, "VLAN %d is already defined on port '%s'" % (e["vlan"], e["parent"]))
            vlans.add((e["parent"], e["vlan"]))
        if e["enabled"] and name not in owner:
            warn(where, "is not in a zone, so no traffic can pass through it")
        if e["type"] == "pppoe" and e["parent"] in owner and name not in owner:
            warn(where, "internet traffic uses '%s', not the port '%s'; put '%s' in the zone instead"
                 % (name, e["parent"], name))

    seen = set()
    for r in net["routes"]:
        where = "route to %s" % (r["destination"] or "?")
        try:
            dest = ipaddress.IPv4Network(r["destination"], strict=False)
            if "/" not in r["destination"]:
                raise ValueError
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            err(where, "the destination must be a network like 10.20.0.0/16")
            continue
        if dest.prefixlen == 0:
            err(where, "the default route is set with the gateway of the internet-facing interface, not here")
            continue
        if not 0 <= r["metric"] <= 9999:
            err(where, "metric must be between 0 and 9999")
        if (dest, r["metric"]) in seen:
            err(where, "listed twice")
        seen.add((dest, r["metric"]))
        if r["interface"] and not IFACE_RE.match(r["interface"]):
            err(where, "invalid interface name: %s" % r["interface"])
        if not r["gateway"]:
            if not r["interface"]:
                err(where, "a route needs a gateway address")
            continue
        try:
            gw = ipaddress.IPv4Address(r["gateway"])
        except ipaddress.AddressValueError:
            err(where, "the gateway must be an address like 192.168.1.254")
            continue
        if gw in dest:
            err(where, "the gateway cannot be inside the network it leads to")
        elif r["enabled"] and nets and not any(gw in n for n, _name in nets):
            warn(where, "the gateway %s is not on a network with a fixed address configured here; the route only "
                        "works while some interface can reach it" % gw)


DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
USER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,30}$")


def principals(cfg):
    """Every user and group name mapped to the addresses known in advance:
    the user's fixed addresses plus the address of a VPN user of the same
    name.  Addresses learned at the sign-in page are added at run time."""
    vpn = {p["name"].lower(): p["address"] for p in cfg["vpn"]["peers"] if p["enabled"]} if cfg["vpn"]["enabled"] else {}
    out = {}
    for user in cfg["users"]:
        addrs = []
        if user["enabled"]:
            addrs = list(user["addresses"])
            if user["name"] in vpn and vpn[user["name"]] not in addrs:
                addrs.append(vpn[user["name"]])
        out.setdefault(user["name"], [])
        out[user["name"]] = addrs
        for group in user["groups"]:
            out.setdefault(group, [])
            out[group] = sorted(set(out[group]) | set(addrs))
    return out


def user_principals(cfg, name):
    """The set names a signed-in user belongs to: the user and their groups."""
    for user in cfg["users"]:
        if user["name"] == name and user["enabled"]:
            return [name] + list(user["groups"])
    return []


def set_name(kind, name):
    """A kernel set name for a user/group ('u') or an application ('a')."""
    import hashlib
    return "%s_%s" % (kind, hashlib.sha256(name.encode()).hexdigest()[:12])


def app_domains(cfg, names):
    wanted = set(names)
    out = []
    for app in cfg["applications"]:
        if app["name"] in wanted:
            out.extend(app["domains"])
    return sorted(set(out))


def rule_apps(cfg):
    """Applications that enabled rules refer to (they need kernel sets)."""
    known = {a["name"] for a in cfg["applications"]}
    used = []
    for rule in cfg["security_rules"]:
        if rule["enabled"]:
            for name in rule["applications"]:
                if name in known and name not in used:
                    used.append(name)
    return used


def rule_principals(cfg):
    known = principals(cfg)
    used = []
    for rule in cfg["security_rules"]:
        if rule["enabled"]:
            for name in rule["users"]:
                if name in known and name not in used:
                    used.append(name)
    return used


def _validate_library(cfg, err, warn):
    for sched in cfg["schedules"]:
        where = "schedule '%s'" % sched["name"]
        if any(d not in DAYS for d in sched["days"]) or len(set(sched["days"])) != len(sched["days"]):
            err(where, "days must be chosen from mon, tue, wed, thu, fri, sat, sun")
        if not TIME_RE.match(sched["start"]) or not TIME_RE.match(sched["end"]):
            err(where, "start and end must be times such as 08:00")
        elif sched["start"] == sched["end"]:
            err(where, "start and end must differ")
    for app in cfg["applications"]:
        where = "application '%s'" % app["name"]
        if not app["domains"]:
            err(where, "list at least one domain")
        for domain in app["domains"]:
            if not DOMAIN_RE.match(domain):
                err(where, "invalid domain: %s" % domain[:60])
    users, groups = set(), set()
    for user in cfg["users"]:
        where = "user '%s'" % user["name"]
        if not USER_NAME_RE.match(user["name"]) or user["name"] == "any":
            err(where, "name must be 1-31 lower-case letters, digits, '.', '_' or '-'")
        elif user["name"] in users:
            err(where, "duplicate name")
        users.add(user["name"])
        for group in user["groups"]:
            if not USER_NAME_RE.match(group) or group == "any":
                err(where, "invalid group name: %s" % group[:40])
            groups.add(group)
        for addr in user["addresses"]:
            if not single_ip(addr):
                err(where, "'%s' is not a single IPv4 address" % addr[:40])
    for name in sorted(users & groups):
        err("user '%s'" % name, "a group has the same name; give them different names")
    known_apps = {a["name"] for a in cfg["applications"]}
    for name in cfg["dns"]["filter"]["block_apps"]:
        if name not in known_apps:
            err("DNS filter", "unknown application: %s" % name)
    zones = {z["name"] for z in cfg["zones"]}
    portal = cfg["identity"]["portal"]
    for name in portal["zones"]:
        if name not in zones:
            err("sign-in page", "unknown zone: %s" % name)
    if not 1 <= portal["hours"] <= 720:
        err("sign-in page", "sign-ins must last between 1 and 720 hours")
    if portal["enabled"] and not portal["zones"]:
        warn("sign-in page", "no zones are chosen, so nobody can reach the sign-in page")
    flood = cfg["system"]["protection"]["flood"]
    for name in flood["zones"]:
        if name not in zones:
            err("flood protection", "unknown zone: %s" % name)
    if not 1 <= flood["new_per_second"] <= 100000:
        err("flood protection", "the limit must be between 1 and 100000 new connections per second")
    if flood["enabled"] and not flood["zones"]:
        warn("flood protection", "no zones are chosen, so nothing is limited")
    return users | groups


def _validate_rule_extras(cfg, rule, where, people, err, warn):
    """Check the user, application, schedule and expiry fields of a rule.
    Returns True if they narrow the rule, False if not, None on an error."""
    ok = True
    for name in rule["users"]:
        if name != "any" and name not in people:
            err(where, "unknown user or group: %s" % name)
            ok = False
    known_apps = {a["name"] for a in cfg["applications"]}
    for name in rule["applications"]:
        if name != "any" and name not in known_apps:
            err(where, "unknown application: %s" % name)
            ok = False
    uses_apps = "any" not in rule["applications"]
    if uses_apps and rule["enabled"] and not cfg["dns"]["enabled"]:
        err(where, "application rules need the firewall's DNS service, which is switched off")
        ok = False
    if rule["schedule"] and rule["schedule"] not in {s["name"] for s in cfg["schedules"]}:
        err(where, "unknown schedule: %s" % rule["schedule"])
        ok = False
    if rule["expires"]:
        try:
            if not DATE_RE.match(rule["expires"]):
                raise ValueError
            day = datetime.date.fromisoformat(rule["expires"])
            if day <= datetime.date.today() and rule["enabled"]:
                warn(where, "expired on %s and no longer matches anything" % rule["expires"])
        except ValueError:
            err(where, "expiry must be a date such as 2027-01-31")
            ok = False
    if not ok:
        return None
    return bool("any" not in rule["users"] or uses_apps or rule["schedule"] or rule["expires"])


def clone(cfg):
    return copy.deepcopy(cfg)
