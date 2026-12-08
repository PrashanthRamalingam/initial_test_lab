"""Configuration model: defaults, normalisation, object resolution, validation.

The configuration is one JSON document.  Everything the firewall does is
derived from it, so this module is the single place that decides what a
valid configuration is.
"""

import copy
import ipaddress
import re

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,30}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$")
ACTIONS = ("allow", "deny", "reject")
FULL_PORTS = [(0, 65535)]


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
        "security_rules": [],
        "nat_rules": [],
    }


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
    out["system"] = {
        "hostname": str(system.get("hostname", base["system"]["hostname"]))[:63],
        "log_default_deny": bool(system.get("log_default_deny", True)),
        "mgmt": {
            "allow_zones": _as_list(mgmt.get("allow_zones", ["any"])) or ["any"],
            "allow_sources": _as_list(mgmt.get("allow_sources", ["any"])) or ["any"],
            "ssh": bool(mgmt.get("ssh", True)),
            "ping": bool(mgmt.get("ping", True)),
        },
    }

    def rows(key):
        value = cfg.get(key, base[key] if key == "services" and key not in cfg else [])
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
    out["security_rules"] = [
        {
            "name": str(r.get("name", "")).strip(),
            "from": _as_list(r.get("from", ["any"])) or ["any"],
            "to": _as_list(r.get("to", ["any"])) or ["any"],
            "source": _as_list(r.get("source", ["any"])) or ["any"],
            "destination": _as_list(r.get("destination", ["any"])) or ["any"],
            "service": _as_list(r.get("service", ["any"])) or ["any"],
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
    check_names("security_rules", cfg["security_rules"], "security rule")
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
        where = "security rule '%s'" % rule["name"]
        ok = check_zones(where, rule["from"]) & check_zones(where, rule["to"])
        if rule["action"] not in ACTIONS:
            err(where, "action must be allow, deny or reject")
            ok = False
        ok_s, src = resolve(where, res.addresses, rule["source"])
        ok_d, dst = resolve(where, res.addresses, rule["destination"])
        ok_v, svc = resolve(where, res.services, rule["service"])
        if ok and ok_s and ok_d and ok_v and rule["enabled"]:
            entry = (rule, res.zone_set(rule["from"]), res.zone_set(rule["to"]), src, dst, svc)
            for other in resolved:
                if (
                    _covers_set(other[1], entry[1])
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
                and "any" in rule["destination"] and "any" in rule["service"]:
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
                err("management access", "the allowed zones have no interfaces; committing would lock you out")
        except ConfigError:
            pass
    elif "any" in mgmt["allow_sources"]:
        warn("management access", "the management interface is reachable from every network")

    return errors, warnings


def clone(cfg):
    return copy.deepcopy(cfg)
