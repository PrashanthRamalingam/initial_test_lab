"""Compile a validated configuration into one atomic nftables ruleset.

The whole firewall lives in a single table (``inet zonegate``).  A commit
replaces that table in one transaction, so traffic never sees a half-built
policy, and nothing outside the table is touched.
"""

from . import feeds as feedlib
from .model import Resolver, address_elements

TABLE = "zonegate"
LOG_GROUP = 73  # NFLOG group the traffic log reader listens on


def _set(items):
    return "{ " + ", ".join(items) + " }"


def _ifset(names):
    return _set('"%s"' % n for n in names)


def _ports(ranges):
    return _set(str(lo) if lo == hi else "%d-%d" % (lo, hi) for lo, hi in ranges)


def _is_full(ranges):
    return len(ranges) == 1 and ranges[0][0] <= 1 and ranges[0][1] == 65535


def service_matches(svc):
    """One nftables match string per protocol the service covers."""
    if svc is None:
        return [""]
    out = []
    for proto in ("tcp", "udp"):
        ranges = svc[proto]
        if not ranges:
            continue
        out.append("meta l4proto %s" % proto if _is_full(ranges) else "%s dport %s" % (proto, _ports(ranges)))
    if svc["icmp"]:
        out.append("meta l4proto icmp")
    return out


def _addr(direction, ranges):
    if ranges is None:
        return ""
    return "ip %s %s" % (direction, _set(address_elements(ranges)))


def _join(*parts):
    return " ".join(p for p in parts if p)


def _log(name, action):
    return 'log prefix "ZG|%s|%s " group %d' % (name, action, LOG_GROUP)


VERDICTS = {"allow": "accept", "deny": "drop", "reject": "jump zg_reject"}


def compile_ruleset(cfg, mgmt_port=8443, store=None):
    """Return (ruleset_text, notes).  cfg must be normalised and valid.

    store is the FeedStore holding downloaded block lists (optional).
    """
    res = Resolver(cfg)
    notes = []
    system = cfg["system"]
    mgmt = system["mgmt"]

    # ---- IP blocklist: checked before anything else, in both directions --
    blocked = feedlib.blocked_ranges(cfg, store)
    block_rules = []
    if blocked:
        for direction in ("saddr", "daddr"):
            if cfg["blocklist"]["log"]:
                block_rules.append(
                    "ip %s @zg_block limit rate 10/second %s" % (direction, _log("blocklist", "deny"))
                )
            block_rules.append('ip %s @zg_block counter drop comment "sys:blocklist"' % direction)
    elif cfg["blocklist"]["enabled"]:
        notes.append("the IP blocklist is enabled but has no entries yet")

    # ---- traffic addressed to the firewall itself ------------------------
    inp = [
        "type filter hook input priority filter; policy drop;",
        'iifname "lo" accept',
    ] + block_rules[: len(block_rules) // 2] + [
        "ct state established,related accept",
        "ct state invalid drop",
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept",
    ]
    any_zone = "any" in mgmt["allow_zones"]
    mgmt_ifaces = [] if any_zone else res.zone_ifaces(mgmt["allow_zones"])
    if any_zone or mgmt_ifaces:
        scope = _join(
            "" if any_zone else "iifname %s" % _ifset(mgmt_ifaces),
            _addr("saddr", res.addresses(mgmt["allow_sources"])),
        )
        ports = [str(int(mgmt_port))] + (["22"] if mgmt["ssh"] else [])
        inp.append(_join(scope, "tcp dport %s" % _set(ports), 'counter accept comment "sys:management"'))
        if mgmt["ping"]:
            inp.append(_join(scope, 'icmp type echo-request counter accept comment "sys:ping"'))
    for scope in cfg["dhcp"]:
        if scope["enabled"]:
            inp.append('iifname "%s" udp dport 67 counter accept comment "sys:dhcp"' % scope["interface"])
    if cfg["dns"]["enabled"] and cfg["dns"]["zones"]:
        dns_ifaces = res.zone_ifaces(cfg["dns"]["zones"])
        if dns_ifaces:
            inp.append(
                'iifname %s meta l4proto { tcp, udp } th dport 53 counter accept comment "sys:dns"'
                % _ifset(dns_ifaces)
            )
    if cfg["vpn"]["enabled"]:
        inp.append('udp dport %d counter accept comment "sys:vpn"' % cfg["vpn"]["port"])
    inp.append('counter comment "sys:input-default-drop"')

    # ---- traffic passing through the firewall ----------------------------
    fwd = [
        "type filter hook forward priority filter; policy drop;",
    ] + block_rules + [
        "ct state established,related accept",
        "ct state invalid drop",
        'meta nfproto ipv6 counter drop comment "sys:ipv6-blocked"',
    ]
    for rule in cfg["security_rules"]:
        if not rule["enabled"]:
            continue
        src_if = res.zone_ifaces(rule["from"])
        dst_if = res.zone_ifaces(rule["to"])
        if not src_if or not dst_if:
            notes.append("security rule '%s' skipped: a zone it uses has no interfaces" % rule["name"])
            continue
        head = _join(
            "iifname %s" % _ifset(src_if),
            "oifname %s" % _ifset(dst_if),
            _addr("saddr", res.addresses(rule["source"])),
            _addr("daddr", res.addresses(rule["destination"])),
        )
        tail = _join(
            _log(rule["name"], rule["action"]) if rule["log"] else "",
            "counter",
            VERDICTS[rule["action"]],
            'comment "rule:%s"' % rule["name"],
        )
        for match in service_matches(res.services(rule["service"])):
            fwd.append(_join(head, match, tail))
    for zone in cfg["zones"]:
        if zone["interfaces"]:
            ifs = _ifset(zone["interfaces"])
            fwd.append('iifname %s oifname %s counter accept comment "sys:same-zone-default"' % (ifs, ifs))
    fwd.append(
        _join(
            _log("cross-zone-default", "deny") if system["log_default_deny"] else "",
            'counter drop comment "sys:cross-zone-default"',
        )
    )

    # ---- address translation ---------------------------------------------
    pre = ["type nat hook prerouting priority dstnat; policy accept;"]
    post = ["type nat hook postrouting priority srcnat; policy accept;"]
    for rule in cfg["nat_rules"]:
        if not rule["enabled"]:
            continue
        tr = rule["translation"]
        src_if = res.zone_ifaces(rule["from"])
        if not src_if:
            notes.append("NAT rule '%s' skipped: its source zone has no interfaces" % rule["name"])
            continue
        comment = 'comment "nat:%s"' % rule["name"]
        common = _join(
            "iifname %s" % _ifset(src_if),
            _addr("saddr", res.addresses(rule["source"])),
            _addr("daddr", res.addresses(rule["destination"])),
        )
        if rule["type"] == "destination":
            if tr["mode"] == "none":
                action = "counter accept"
            else:
                target = tr["address"] + (":%d" % tr["port"] if tr["port"] else "")
                action = "counter dnat ip to %s" % target
            for match in service_matches(res.services(rule["service"])):
                pre.append(_join(common, match, action, comment))
        else:
            dst_if = res.zone_ifaces(rule["to"])
            if not dst_if:
                notes.append("NAT rule '%s' skipped: its destination zone has no interfaces" % rule["name"])
                continue
            if tr["mode"] == "interface":
                action = "counter masquerade"
            elif tr["mode"] == "static":
                action = "counter snat ip to %s" % tr["address"]
            else:
                action = "counter accept"
            for match in service_matches(res.services(rule["service"])):
                post.append(_join("oifname %s" % _ifset(dst_if), common, match, action, comment))

    def chain(name, lines):
        return "    chain %s {\n%s\n    }" % (name, "\n".join("        " + line for line in lines))

    sets = []
    if blocked:
        sets.append(
            "    set zg_block {\n        type ipv4_addr\n        flags interval\n        elements = { %s }\n    }"
            % ", ".join(address_elements(blocked))
        )
    body = "\n".join(
        sets
        + [
            chain(
                "zg_reject",
                ["meta l4proto tcp reject with tcp reset", "reject with icmpx type admin-prohibited"],
            ),
            chain("input", inp),
            chain("forward", fwd),
            chain("prerouting", pre),
            chain("postrouting", post),
        ]
    )
    text = "table inet %s\ndelete table inet %s\ntable inet %s {\n%s\n}\n" % (TABLE, TABLE, TABLE, body)
    return text, notes
