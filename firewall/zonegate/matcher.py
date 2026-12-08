"""Policy test: explain what the configuration would do with one packet.

This mirrors the order the kernel evaluates the compiled ruleset in:
destination NAT, then security policy (on the translated destination),
then source NAT.
"""

import ipaddress

import datetime

from .model import ConfigError, Resolver, in_ranges, principals, user_principals


def _zone_ok(zone_set, zone):
    return zone_set is None or zone in zone_set


def _addr_ok(ranges, ip):
    return ranges is None or in_ranges(ip, ranges)


def _svc_ok(svc, proto, port):
    if svc is None:
        return True
    if proto == "icmp":
        return svc["icmp"]
    return in_ranges(port, svc.get(proto, []))


def trace(cfg, packet):
    res = Resolver(cfg)
    from_zone = str(packet.get("from", "")).strip()
    to_zone = str(packet.get("to", "")).strip()
    proto = str(packet.get("protocol", "tcp")).strip().lower()
    for zone in (from_zone, to_zone):
        if zone not in res.zones:
            raise ConfigError("unknown zone: %s" % zone)
    if proto not in ("tcp", "udp", "icmp"):
        raise ConfigError("protocol must be tcp, udp or icmp")
    try:
        src = int(ipaddress.IPv4Address(str(packet.get("source", "")).strip()))
        dst = int(ipaddress.IPv4Address(str(packet.get("destination", "")).strip()))
    except ipaddress.AddressValueError:
        raise ConfigError("source and destination must be IPv4 addresses")
    port = 0
    if proto != "icmp":
        try:
            port = int(packet.get("port"))
        except (TypeError, ValueError):
            raise ConfigError("a destination port is required for tcp and udp")
        if not (0 <= port <= 65535):
            raise ConfigError("port out of range")

    steps = []
    ip = lambda n: str(ipaddress.IPv4Address(n))

    # Who and what: a named user (or the owner of a fixed address) and,
    # optionally, the application the connection belongs to.
    user = str(packet.get("user", "") or "").strip().lower()
    application = str(packet.get("application", "") or "").strip()
    people = principals(cfg)
    if user and user not in {u["name"] for u in cfg["users"]}:
        raise ConfigError("unknown user: %s" % user)
    if application and application not in {a["name"] for a in cfg["applications"]}:
        raise ConfigError("unknown application: %s" % application)
    member_of = set(user_principals(cfg, user)) if user else {
        name for name, addrs in people.items() if ip(src) in addrs}
    today = datetime.date.today().isoformat()

    def extras_ok(rule):
        if "any" not in rule["users"] and not member_of & set(rule["users"]):
            return False
        if "any" not in rule["applications"] and application not in rule["applications"]:
            return False
        if rule["expires"] and rule["expires"] <= today:
            return False
        return True

    # 1. destination NAT
    for rule in cfg["nat_rules"]:
        if not rule["enabled"] or rule["type"] != "destination":
            continue
        if (
            _zone_ok(res.zone_set(rule["from"]), from_zone)
            and _addr_ok(res.addresses(rule["source"]), src)
            and _addr_ok(res.addresses(rule["destination"]), dst)
            and _svc_ok(res.services(rule["service"]), proto, port)
        ):
            tr = rule["translation"]
            if tr["mode"] == "none":
                steps.append("Destination NAT: rule '%s' matched (no translation)" % rule["name"])
            else:
                new_dst = int(ipaddress.IPv4Address(tr["address"]))
                new_port = tr["port"] or port
                steps.append(
                    "Destination NAT: rule '%s' rewrites %s:%s to %s:%s"
                    % (rule["name"], ip(dst), port, ip(new_dst), new_port)
                )
                dst, port = new_dst, new_port
            break
    else:
        steps.append("Destination NAT: no rule matched")

    # 2. security policy
    verdict, matched = None, None
    for rule in cfg["security_rules"]:
        if not rule["enabled"]:
            continue
        if (
            _zone_ok(res.zone_set(rule["from"]), from_zone)
            and _zone_ok(res.zone_set(rule["to"]), to_zone)
            and _addr_ok(res.addresses(rule["source"]), src)
            and _addr_ok(res.addresses(rule["destination"]), dst)
            and _svc_ok(res.services(rule["service"]), proto, port)
            and extras_ok(rule)
        ):
            verdict, matched = rule["action"], rule["name"]
            steps.append("Access rules: rule '%s' matched, action %s" % (matched, verdict))
            if rule["schedule"]:
                steps.append("Note: rule '%s' only applies during schedule '%s'; outside it the next matching rule decides"
                             % (matched, rule["schedule"]))
            break
    if verdict is None:
        if from_zone == to_zone:
            verdict, matched = "allow", "same-zone-default"
        else:
            verdict, matched = "deny", "cross-zone-default"
        steps.append("Access rules: no rule matched, %s applies (%s)" % (matched, verdict))

    # 3. source NAT
    if verdict == "allow":
        for rule in cfg["nat_rules"]:
            if not rule["enabled"] or rule["type"] != "source":
                continue
            if (
                _zone_ok(res.zone_set(rule["from"]), from_zone)
                and _zone_ok(res.zone_set(rule["to"]), to_zone)
                and _addr_ok(res.addresses(rule["source"]), src)
                and _addr_ok(res.addresses(rule["destination"]), dst)
                and _svc_ok(res.services(rule["service"]), proto, port)
            ):
                tr = rule["translation"]
                if tr["mode"] == "interface":
                    steps.append("Source NAT: rule '%s' hides the source behind the egress interface address" % rule["name"])
                elif tr["mode"] == "static":
                    steps.append("Source NAT: rule '%s' rewrites the source to %s" % (rule["name"], tr["address"]))
                else:
                    steps.append("Source NAT: rule '%s' matched (no translation)" % rule["name"])
                break
        else:
            steps.append("Source NAT: no rule matched")

    notes = []
    for zone in (from_zone, to_zone):
        if not res.zones[zone]["interfaces"]:
            notes.append("zone '%s' has no interfaces, so real traffic cannot arrive in it yet" % zone)
    return {
        "verdict": verdict,
        "rule": matched,
        "steps": steps,
        "notes": notes,
        "final": {"destination": ip(dst), "port": port},
    }
