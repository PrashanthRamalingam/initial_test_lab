"""Compile a validated configuration into one atomic nftables ruleset.

The whole firewall lives in a single table (``inet zonegate``).  A commit
replaces that table in one transaction, so traffic never sees a half-built
policy, and nothing outside the table is touched.
"""

from . import feeds as feedlib
from .model import DAYS, REFUSE_MARK, Resolver, address_elements, principals, rule_apps, rule_principals, set_name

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
DAY_NAMES = dict(zip(DAYS, ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")))
APP_SET_SECONDS = 12 * 3600  # how long an address learned from DNS stays in an application set


def schedule_match(sched):
    """Kernel match for a schedule.  Times are the firewall's local time."""
    days = "meta day %s" % _set('"%s"' % DAY_NAMES[d] for d in DAYS if d in sched["days"]) if sched["days"] else ""
    if sched["start"] < sched["end"]:
        hours = 'meta hour "%s"-"%s"' % (sched["start"], sched["end"])
    else:  # runs past midnight
        hours = 'meta hour != "%s"-"%s"' % (sched["end"], sched["start"])
    return _join(days, hours)


def compile_ruleset(cfg, mgmt_port=8443, store=None, carry=None, portal_port=8444, inspect_queues=None):
    """Return (ruleset_text, notes).  cfg must be normalised and valid.

    store is the FeedStore holding downloaded block lists (optional).
    carry maps a set name to [(address, seconds_left)]: addresses learned at
    run time (sign-ins, application lookups) that must survive the reload.
    """
    carry = carry or {}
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
    portal = cfg["identity"]["portal"]
    if portal["enabled"]:
        portal_ifaces = res.zone_ifaces(portal["zones"]) if portal["zones"] else []
        if portal_ifaces:
            inp.append('iifname %s tcp dport %d counter accept comment "sys:sign-in"'
                       % (_ifset(portal_ifaces), int(portal_port)))
    inp.append('counter comment "sys:input-default-drop"')

    # ---- flood protection: cap new connections per source address -------
    prot = system["protection"]
    flood = prot["flood"]
    flood_ifaces = res.zone_ifaces(flood["zones"]) if flood["enabled"] and flood["zones"] else []
    if flood_ifaces:
        rate = flood["new_per_second"]
        flood_rule = (
            'iifname %s ct state new add @zg_flood { ip saddr limit rate over %d/second burst %d packets } '
            'counter drop comment "sys:flood"' % (_ifset(flood_ifaces), rate, rate * 2)
        )
        at = inp.index("ct state invalid drop") + 1
        inp.insert(at, flood_rule)

    # ---- anti-spoofing: drop packets whose source could not have arrived
    #      on that interface (reverse path check), before anything else ----
    zoned = sorted({i for z in cfg["zones"] for i in z["interfaces"]})
    guard = ["type filter hook prerouting priority raw; policy accept;"]
    if prot["anti_spoof"] and zoned:
        guard.append("iifname %s ip saddr 0.0.0.0 udp dport 67 accept" % _ifset(zoned))  # DHCP requests
        guard.append(
            'iifname %s meta nfproto ipv4 fib saddr . iif oif missing limit rate 5/second %s'
            % (_ifset(zoned), _log("anti-spoof", "deny"))
        )
        guard.append('iifname %s meta nfproto ipv4 fib saddr . iif oif missing counter drop comment "sys:anti-spoof"'
                     % _ifset(zoned))

    schedules = {s["name"]: s for s in cfg["schedules"]}
    people = principals(cfg)

    # ---- traffic passing through the firewall ----------------------------
    # A connection through a link with a smaller packet size (PPPoE, or a
    # port set below 1500) must agree on smaller segments, or large packets
    # vanish wherever "packet too big" messages are filtered on the way.
    small = any(e["enabled"] and (e["type"] == "pppoe" or 0 < e["mtu"] < 1500) for e in cfg["network"]["interfaces"])
    fwd = [
        "type filter hook forward priority filter; policy drop;",
    ] + (['tcp flags syn / syn,rst tcp option maxseg size set rt mtu comment "sys:fit-packet-size"'] if small else []) \
      + block_rules + [
        "ct state established,related accept",
        "ct state invalid drop",
        'meta nfproto ipv6 counter drop comment "sys:ipv6-blocked"',
    ] + ([flood_rule] if flood_ifaces else [])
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
            schedule_match(schedules[rule["schedule"]]) if rule["schedule"] else "",
            'meta time < "%s 00:00:00"' % rule["expires"] if rule["expires"] else "",
        )
        who = [""] if "any" in rule["users"] else ["ip saddr @%s" % set_name("u", n) for n in rule["users"]]
        what = [""] if "any" in rule["applications"] else [
            "ip daddr @%s" % set_name("a", n) for n in rule["applications"]]
        tail = _join(
            _log(rule["name"], rule["action"]) if rule["log"] else "",
            "counter",
            VERDICTS[rule["action"]],
            'comment "rule:%s"' % rule["name"],
        )
        for match in service_matches(res.services(rule["service"])):
            for user_match in who:
                for app_match in what:
                    fwd.append(_join(head, user_match, app_match, match, tail))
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

    # ---- intrusion prevention: whatever the access rules allowed is handed
    #      to the inspection engine, which gives the final verdict.  This is
    #      a later chain on the same hook, so denied traffic never gets here.
    inspect = None
    ips = cfg["ips"]
    if ips["enabled"] and inspect_queues:
        flags = ([] if ips["on_failure"] == "block" else ["bypass"]) + (["fanout"] if len(inspect_queues) > 1 else [])
        target = "queue %sto %s" % (
            "flags %s " % ",".join(flags) if flags else "",
            "%d-%d" % (inspect_queues[0], inspect_queues[-1]) if len(inspect_queues) > 1 else "%d" % inspect_queues[0],
        )
        tail = 'counter %s comment "sys:inspect"' % target
        inspect = ["type filter hook forward priority 10; policy accept;"]
        scope = res.zone_ifaces(ips["zones"]) if ips["zones"] else []
        if ips["zones"] and not scope:
            notes.append("intrusion prevention inspects nothing: its zones have no interfaces")
        elif scope:
            inspect.append("iifname %s %s" % (_ifset(scope), tail))
            inspect.append("oifname %s %s" % (_ifset(scope), tail))
        else:
            inspect.append(tail)

    # Connections the engine tagged for refusal are answered here, after it.
    refuse = None
    if ips["enabled"]:
        refuse = ["type filter hook forward priority 20; policy accept;",
                  'meta mark & 0x%08x == 0x%08x counter jump zg_reject comment "sys:app-refused"'
                  % (REFUSE_MARK, REFUSE_MARK)]

    def chain(name, lines):
        return "    chain %s {\n%s\n    }" % (name, "\n".join("        " + line for line in lines))

    def timed(set_name_, static=()):
        items = list(static) + ["%s timeout %ds" % (ip, max(1, int(left)))
                                for ip, left in carry.get(set_name_, []) if ip not in static]
        return ("\n        elements = { %s }" % ", ".join(items)) if items else ""

    sets = []
    if flood_ifaces:
        sets.append("    set zg_flood {\n        type ipv4_addr\n        flags dynamic\n        timeout 1m\n"
                    "        size 65536\n    }")
    for name in rule_principals(cfg):
        sname = set_name("u", name)
        sets.append("    set %s {\n        comment \"user or group %s\"\n        type ipv4_addr\n        flags timeout\n"
                    "        size 4096%s\n    }" % (sname, name, timed(sname, people[name])))
    for name in rule_apps(cfg):
        sname = set_name("a", name)
        sets.append("    set %s {\n        comment \"application %s\"\n        type ipv4_addr\n        flags timeout\n"
                    "        timeout %ds\n        size 65535%s\n    }" % (sname, name, APP_SET_SECONDS, timed(sname)))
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
            chain("guard", guard),
            chain("input", inp),
            chain("forward", fwd),
        ]
        + ([chain("inspect", inspect)] if inspect else [])
        + ([chain("refuse", refuse)] if refuse else [])
        + [
            chain("prerouting", pre),
            chain("postrouting", post),
        ]
    )
    text = "table inet %s\ndelete table inet %s\ntable inet %s {\n%s\n}\n" % (TABLE, TABLE, TABLE, body)
    return text, notes
