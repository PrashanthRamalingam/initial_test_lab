"""Unit tests: run anywhere, no root needed.   python3 -m unittest tests.test_unit"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zonegate import feeds, ips, model, netcfg, services, vpn  # noqa: E402
from zonegate.auth import Auth, hash_password, totp_code, totp_match, verify_password  # noqa: E402
from zonegate.compiler import compile_ruleset  # noqa: E402
from zonegate.engine import CommitError, DryRunBackend, Engine  # noqa: E402
from zonegate.health import system_health  # noqa: E402
from zonegate.identity import Identity  # noqa: E402
from zonegate.matcher import trace  # noqa: E402
from zonegate.nflog import TrafficLog, decode_packet, A_PAYLOAD, A_PREFIX  # noqa: E402
from zonegate.server import build_server  # noqa: E402


def sample():
    cfg = model.default_config()
    cfg["zones"] = [
        {"name": "inside", "interfaces": ["in0"]},
        {"name": "outside", "interfaces": ["out0"]},
        {"name": "dmz", "interfaces": ["dmz0"]},
    ]
    cfg["addresses"] = [{"name": "web-srv", "value": "10.2.0.10"}, {"name": "lan", "value": "10.1.0.0/24"}]
    cfg["address_groups"] = [{"name": "internal", "members": ["lan", "web-srv"]}]
    cfg["security_rules"] = [
        {"name": "web-out", "from": ["inside"], "to": ["outside"], "source": ["lan"],
         "service": ["http", "https"], "action": "allow"},
        {"name": "publish-web", "from": ["outside"], "to": ["dmz"], "destination": ["web-srv"],
         "service": ["http"], "action": "allow"},
    ]
    cfg["nat_rules"] = [
        {"name": "internet", "type": "source", "from": ["inside"], "to": ["outside"]},
        {"name": "pub-web", "type": "destination", "from": ["outside"], "destination": ["203.0.113.1"],
         "service": ["tcp/8080"], "translation": {"address": "10.2.0.10", "port": 80}},
    ]
    cfg["system"]["mgmt"]["allow_zones"] = ["inside"]
    return model.normalize(cfg)


class ModelTests(unittest.TestCase):
    def test_sample_is_valid(self):
        errors, warnings = model.validate(sample())
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])

    def test_address_forms(self):
        self.assertEqual(model.parse_address("10.0.0.1"), (167772161, 167772161))
        self.assertEqual(model.parse_address("10.0.0.7/24"), (167772160, 167772415))
        self.assertEqual(model.parse_address("10.0.0.1-10.0.0.3"), (167772161, 167772163))
        for bad in ("10.0.0.300", "hello", "10.0.0.9-10.0.0.1", "fe80::1", ""):
            with self.assertRaises(model.ConfigError):
                model.parse_address(bad)

    def test_overlapping_addresses_merge(self):
        ranges = model.merge_ranges([model.parse_address(a) for a in ("10.0.0.0/24", "10.0.0.5", "10.0.1.0/24")])
        self.assertEqual(model.address_elements(ranges), ["10.0.0.0/23"])

    def test_ports(self):
        self.assertEqual(model.parse_ports("80,443,8000-8100,81"), [(80, 81), (443, 443), (8000, 8100)])
        self.assertEqual(model.parse_ports(""), [(0, 65535)])
        for bad in ("70000", "abc", "90-80"):
            with self.assertRaises(model.ConfigError):
                model.parse_ports(bad)

    def errors_of(self, mutate):
        cfg = sample()
        mutate(cfg)
        return " | ".join(e["message"] for e in model.validate(model.normalize(cfg))[0])

    def test_rejects_bad_input(self):
        self.assertIn("unknown zone", self.errors_of(lambda c: c["security_rules"][0].update({"from": ["nowhere"]})))
        self.assertIn("unknown address", self.errors_of(lambda c: c["security_rules"][0].update({"source": ["ghost"]})))
        self.assertIn("unknown service", self.errors_of(lambda c: c["security_rules"][0].update({"service": ["gopher"]})))
        self.assertIn("duplicate", self.errors_of(lambda c: c["zones"].append({"name": "inside"})))
        self.assertIn("already in zone", self.errors_of(lambda c: c["zones"][1].update({"interfaces": ["in0"]})))
        self.assertIn("invalid interface", self.errors_of(lambda c: c["zones"][0].update({"interfaces": ['x" accept; #']})))
        self.assertIn("name must be", self.errors_of(lambda c: c["security_rules"][0].update({"name": 'a" drop'})))
        self.assertIn("loop", self.errors_of(lambda c: c["address_groups"][0].update({"members": ["internal"]})))
        self.assertIn("lock you out", self.errors_of(lambda c: c["zones"][0].update({"interfaces": []})))
        self.assertIn("specific original destination", self.errors_of(lambda c: c["nat_rules"][1].update({"destination": ["any"]})))
        self.assertIn("TCP only or UDP only", self.errors_of(lambda c: c["nat_rules"][1].update({"service": ["any"]})))

    def test_shadowed_rule_warning(self):
        cfg = sample()
        cfg["security_rules"].append(
            {"name": "late", "from": ["inside"], "to": ["outside"], "source": ["10.1.0.5"],
             "service": ["tcp/443"], "action": "deny"})
        warnings = model.validate(model.normalize(cfg))[1]
        self.assertTrue(any("shadowed by earlier rule 'web-out'" in w["message"] for w in warnings))

    def test_normalize_drops_junk(self):
        cfg = model.normalize({"zones": [{"name": "a", "evil": 1}, "junk"], "bogus": True})
        self.assertEqual(cfg["zones"], [{"name": "a", "interfaces": [], "description": ""}])
        self.assertNotIn("bogus", cfg)
        with self.assertRaises(model.ConfigError):
            model.normalize([])


class CompilerTests(unittest.TestCase):
    def test_ruleset_contents(self):
        text, notes = compile_ruleset(sample(), 8443)
        self.assertEqual(notes, [])
        self.assertIn('iifname { "in0" } oifname { "out0" } ip saddr { 10.1.0.0/24 } tcp dport { 80, 443 }', text)
        self.assertIn('log prefix "ZG|web-out|allow " group 73 counter accept comment "rule:web-out"', text)
        self.assertIn("dnat ip to 10.2.0.10:80", text)
        self.assertIn('oifname { "out0" } iifname { "in0" } counter masquerade', text)
        self.assertIn('iifname { "in0" } tcp dport { 8443, 22 } counter accept comment "sys:management"', text)
        self.assertIn("policy drop", text)
        self.assertLess(text.index("rule:web-out"), text.index("rule:publish-web"))
        self.assertLess(text.index("rule:publish-web"), text.index("sys:cross-zone-default"))

    def test_disabled_and_unzoned_rules_are_left_out(self):
        cfg = sample()
        cfg["security_rules"][0]["enabled"] = False
        cfg["zones"][2]["interfaces"] = []
        text, notes = compile_ruleset(cfg, 8443)
        self.assertNotIn("rule:web-out", text)
        self.assertNotIn("rule:publish-web", text)
        self.assertTrue(any("publish-web" in n for n in notes))

    @unittest.skipUnless(shutil.which("nft") and os.geteuid() == 0, "needs nft and root")
    def test_nft_accepts_ruleset(self):
        cfg = sample()
        cfg["security_rules"].append(
            {"name": "mixed", "from": ["any"], "to": ["dmz"], "source": ["10.1.0.1-10.1.0.9", "internal"],
             "service": ["dns-udp", "ping", "tcp/1-65535"], "action": "reject", "log": False})
        cfg["nat_rules"].append({"name": "static", "type": "source", "from": ["dmz"], "to": ["outside"],
                                 "translation": {"mode": "static", "address": "203.0.113.9"}})
        cfg = model.normalize(cfg)
        self.assertEqual(model.validate(cfg)[0], [])
        text, _ = compile_ruleset(cfg, 8443)
        proc = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


def rich():
    """The sample configuration plus schedules, applications, users and protection."""
    cfg = sample()
    cfg["dns"].update(enabled=True, zones=["inside"])
    cfg["schedules"] = [{"name": "work", "days": ["mon", "tue", "wed", "thu", "fri"], "start": "08:00", "end": "18:00"},
                        {"name": "night", "days": [], "start": "22:00", "end": "06:00"}]
    cfg["applications"] = [{"name": "video", "domains": ["Video.Example.", "cdn.example"]}]
    cfg["users"] = [{"name": "Asha", "groups": ["staff"], "addresses": ["10.1.0.10"]},
                    {"name": "bo", "groups": ["staff", "it"]}, {"name": "gone", "groups": ["it"], "enabled": False,
                                                                 "addresses": ["10.1.0.66"]}]
    cfg["vpn"].update(enabled=True, peers=[{"name": "bo", "public_key": "A" * 43 + "=", "address": "10.99.0.2"}])
    cfg["identity"] = {"portal": {"enabled": True, "zones": ["inside"], "hours": 8}}
    cfg["system"]["protection"] = {"flood": {"enabled": True, "zones": ["outside"], "new_per_second": 50}}
    cfg["security_rules"] = [
        {"name": "staff-web", "from": ["inside"], "to": ["outside"], "users": ["staff"], "service": ["https"],
         "schedule": "work", "action": "allow"},
        {"name": "no-video", "from": ["inside"], "to": ["outside"], "applications": ["video"], "action": "deny",
         "expires": "2099-01-01"},
        {"name": "it-night", "from": ["inside"], "to": ["outside"], "users": ["asha", "it"], "schedule": "night",
         "action": "allow"},
    ] + cfg["security_rules"]
    return model.normalize(cfg)


class LibraryTests(unittest.TestCase):
    def test_rich_config_is_valid_and_loads(self):
        cfg = rich()
        errors, warnings = model.validate(cfg)
        self.assertEqual(errors, [])
        self.assertNotIn("shadowed", json.dumps(warnings), "a rule narrowed by user, app or time shadows nothing")
        carry = {model.set_name("u", "staff"): [("10.1.0.77", 3600)], model.set_name("a", "video"): [("198.51.100.9", 60)]}
        text, _ = compile_ruleset(cfg, 8443, None, carry, 8444)
        staff, it, video = model.set_name("u", "staff"), model.set_name("u", "it"), model.set_name("a", "video")
        for expected in (
            'meta day { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday" } meta hour "08:00"-"18:00" ip saddr @%s tcp dport { 443 }' % staff,
            'meta time < "2099-01-01 00:00:00" ip daddr @%s' % video,
            'meta hour != "06:00"-"22:00" ip saddr @%s' % it,
            "elements = { 10.1.0.10, 10.99.0.2, 10.1.0.77 timeout 3600s }",
            "elements = { 198.51.100.9 timeout 60s }",
            'fib saddr . iif oif missing counter drop comment "sys:anti-spoof"',
            'ip saddr 0.0.0.0 udp dport 67 accept',
            'iifname { "out0" } ct state new add @zg_flood { ip saddr limit rate over 50/second burst 100 packets }',
            'iifname { "in0" } tcp dport 8444 counter accept comment "sys:sign-in"',
        ):
            self.assertIn(expected, text)
        self.assertNotIn("10.1.0.66", text, "a disabled user's address is not in any set")
        if shutil.which("nft") and shutil.which("unshare") and os.geteuid() == 0:
            proc = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
        plain = sample()
        plain["system"]["protection"]["anti_spoof"] = False
        text = compile_ruleset(plain, 8443)[0]
        for absent in ("fib saddr", "zg_flood", "sys:sign-in", " set u_", " set a_"):
            self.assertNotIn(absent, text)

    def test_people_and_sets(self):
        cfg = rich()
        self.assertEqual(model.principals(cfg), {"asha": ["10.1.0.10"], "bo": ["10.99.0.2"], "gone": [],
                                                 "staff": ["10.1.0.10", "10.99.0.2"], "it": ["10.99.0.2"]})
        self.assertEqual(model.user_principals(cfg, "bo"), ["bo", "staff", "it"])
        self.assertEqual(model.user_principals(cfg, "gone"), [])
        self.assertEqual(model.app_domains(cfg, ["video"]), ["cdn.example", "video.example"])
        self.assertRegex(model.set_name("u", "any name.with-odd chars"), r"^u_[0-9a-f]{12}$")

    def test_rejects_bad_library_entries(self):
        def errors(change):
            cfg = rich()
            change(cfg)
            return json.dumps(model.validate(model.normalize(cfg))[0])

        self.assertIn("days must be", errors(lambda c: c["schedules"][0].update(days=["funday"])))
        self.assertIn("times such as", errors(lambda c: c["schedules"][0].update(start="8am")))
        self.assertIn("must differ", errors(lambda c: c["schedules"][0].update(end="08:00")))
        self.assertIn("unknown schedule", errors(lambda c: c["security_rules"][0].update(schedule="nope")))
        self.assertIn("expiry must be", errors(lambda c: c["security_rules"][1].update(expires="2030-02-31")))
        self.assertIn("invalid domain", errors(lambda c: c["applications"][0].update(domains=["bad domain"])))
        self.assertIn("at least one domain", errors(lambda c: c["applications"][0].update(domains=[])))
        self.assertIn("unknown application", errors(lambda c: c["security_rules"][1].update(applications=["x"])))
        self.assertIn("unknown application", errors(lambda c: c["dns"]["filter"].update(block_apps=["x"])))
        self.assertIn("need the firewall's DNS", errors(lambda c: c["dns"].update(enabled=False)))
        self.assertIn("unknown user or group", errors(lambda c: c["security_rules"][0].update(users=["nobody"])))
        self.assertIn("not a single IPv4", errors(lambda c: c["users"][0].update(addresses=["10.0.0.0/8"])))
        self.assertIn("a group has the same name", errors(lambda c: c["users"][1].update(groups=["asha"])))
        self.assertIn("duplicate name", errors(lambda c: c["users"].append({"name": "bo"})))
        self.assertIn("unknown zone", errors(lambda c: c["identity"]["portal"].update(zones=["mars"])))
        self.assertIn("between 1 and 100000", errors(lambda c: c["system"]["protection"]["flood"].update(new_per_second=0)))
        cfg = rich()
        cfg["security_rules"][1]["expires"] = "2020-01-01"
        self.assertIn("expired on 2020-01-01", json.dumps(model.validate(cfg)[1]))

    def test_applications_reach_the_dns_service(self):
        cfg = rich()
        main, _ = services.render_dnsmasq(cfg, None, "/tmp/x", "/tmp/x/b.conf")
        self.assertIn("nftset=/cdn.example/video.example/4#inet#zonegate#%s" % model.set_name("a", "video"), main)
        cfg["dns"]["filter"].update(enabled=True, block_apps=["video"], allow=["cdn.example"])
        self.assertEqual(feeds.blocked_domains(cfg, None), ["video.example"])

    def test_rule_tester_understands_users_and_applications(self):
        cfg = rich()
        ask = lambda **kw: trace(cfg, dict({"from": "inside", "to": "outside", "source": "10.1.0.200",
                                            "destination": "198.51.100.5", "protocol": "tcp", "port": 443}, **kw))
        self.assertEqual(ask(source="10.1.0.10")["rule"], "staff-web", "a fixed address identifies the user")
        self.assertEqual(ask(user="bo")["rule"], "staff-web")
        self.assertIn("schedule 'work'", " ".join(ask(user="bo")["steps"]))
        self.assertEqual(ask(source="10.1.0.9")["rule"], "web-out", "an unknown device skips the user rules")
        self.assertEqual(ask(application="video")["rule"], "no-video")
        self.assertEqual(ask(user="bo", port=22)["rule"], "it-night")
        with self.assertRaises(model.ConfigError):
            ask(user="nobody")

    def test_sign_in(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        added, removed = [], []
        ident = Identity(folder, lambda *a: added.append(a), lambda *a: removed.append(a))
        cfg = rich()
        self.assertIn("no such user", ident.set_password(cfg, "nobody", "long enough password"))
        self.assertTrue(ident.set_password(cfg, "bo", "short"))
        self.assertEqual(ident.set_password(cfg, "bo", "long enough password"), "")
        self.assertEqual(ident.set_password(cfg, "gone", "long enough password"), "")
        self.assertTrue(ident.login(cfg, "bo", "wrong", "10.1.0.30"))
        self.assertTrue(ident.login(cfg, "gone", "long enough password", "10.1.0.30"), "disabled users cannot sign in")
        self.assertEqual(ident.login(cfg, " BO ", "long enough password", "10.1.0.30"), "")
        self.assertEqual({a[0] for a in added}, {model.set_name("u", n) for n in ("bo", "staff", "it")})
        self.assertEqual({a[1:] for a in added}, {("10.1.0.30", 8 * 3600)})
        self.assertEqual(ident.who(cfg, "10.1.0.30"), "bo")
        self.assertEqual(ident.who(cfg, "10.1.0.10"), "asha")
        self.assertEqual(ident.who(cfg, "10.99.0.2"), "bo")
        self.assertEqual(ident.who(cfg, "10.1.0.31"), "")
        carry = ident.carry(cfg)
        self.assertEqual(set(carry), {model.set_name("u", n) for n in ("bo", "staff", "it")})
        again = Identity(folder)
        self.assertEqual([s["user"] for s in again.sessions(cfg)], ["bo"], "sign-ins survive a restart")
        self.assertTrue(ident.logout(cfg, "10.1.0.30"))
        self.assertEqual(len(removed), 3)
        self.assertEqual(ident.sessions(cfg), [])
        # Sign-in stops working when the page is switched off, and wrong guesses lock the address.
        off = rich()
        off["identity"]["portal"]["enabled"] = False
        self.assertTrue(ident.login(off, "bo", "long enough password", "10.1.0.30"))
        for _ in range(5):
            ident.login(cfg, "bo", "guess", "10.1.0.40")
        self.assertIn("Too many", ident.login(cfg, "bo", "long enough password", "10.1.0.40"))
        self.assertEqual(ident.login(cfg, "bo", "long enough password", "10.1.0.41"), "")
        with open(os.path.join(folder, "portal-users.json")) as fh:
            self.assertNotIn("long enough password", fh.read())

    def test_insights_and_health(self):
        log = TrafficLog(73)
        log.enrich = lambda r: r.update(user="asha") if r["src"] == "10.1.0.10" else None
        for src, action, port in (("10.1.0.10", "allow", 443), ("10.1.0.10", "allow", 443), ("203.0.113.9", "deny", 22)):
            log.add({"time": 1.0, "rule": "r-" + action, "action": action, "src": src, "dst": "198.51.100.1",
                     "proto": "tcp", "dport": port})
        s = log.summary()
        self.assertEqual((s["total"], s["allowed"], s["blocked"]), (3, 2, 1))
        self.assertEqual(s["sources"][0], {"name": "10.1.0.10", "count": 2})
        self.assertEqual(s["blocked_sources"], [{"name": "203.0.113.9", "count": 1}])
        self.assertEqual(s["services"][0], {"name": "tcp/443", "count": 2})
        self.assertEqual(s["users"], [{"name": "asha", "count": 2}])
        health = system_health(sample(), tempfile.gettempdir())
        self.assertGreater(health["memory_total"], 0)
        self.assertGreater(health["disk_total"], 0)
        self.assertEqual({i["name"]: i["state"] for i in health["interfaces"]},
                         {"in0": "missing", "out0": "missing", "dmz0": "missing"})


class ServicesTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.store = feeds.FeedStore(self.dir)

    def full(self):
        cfg = sample()
        cfg["dhcp"] = [{"interface": "in0", "start": "10.1.0.100", "end": "10.1.0.200", "lease_hours": 8,
                        "domain": "office.lan",
                        "reservations": [{"name": "printer", "mac": "AA-BB-CC-00-00-01", "ip": "10.1.0.50"}]}]
        cfg["dns"] = {"enabled": True, "zones": ["inside"], "upstream": ["9.9.9.9"],
                      "records": [{"name": "nas.lan", "ip": "10.1.0.5"}],
                      "filter": {"enabled": True, "block": ["Ads.Example"], "allow": ["ok.example"],
                                 "feeds": [{"name": "mal", "url": "https://lists.example/hosts.txt"}]}}
        cfg["blocklist"] = {"enabled": True, "block": ["198.51.100.0/24"], "allow": ["198.51.100.7"],
                            "countries": ["KP"], "feeds": [{"name": "drop", "url": "https://lists.example/drop.txt"}]}
        return model.normalize(cfg)

    def test_full_config_is_valid(self):
        self.assertEqual(model.validate(self.full())[0], [])

    def test_blocked_lookups_are_reported(self):
        cfg = self.full()
        cfg["applications"] = [{"name": "video", "domains": ["video.example"]}]
        cfg["dns"]["filter"]["block_apps"] = ["video"]
        cfg = model.normalize(cfg)
        main, _ = services.render_dnsmasq(cfg, self.store, "/d", "/d/block.conf")
        self.assertIn("log-queries=extra", main)
        self.assertIn("log-facility=/d/dns.log", main)
        cfg["dns"]["filter"]["enabled"] = False
        self.assertNotIn("log-queries", services.render_dnsmasq(cfg, self.store, "/d", "/d/block.conf")[0])

        parse = services.parse_blocked_lookup
        head = "Dec  8 11:54:17 dnsmasq[196]: "
        self.assertEqual(parse(head + "1 10.1.0.5/32891 config WWW.Video.example is 0.0.0.0"), ("10.1.0.5", "www.video.example"))
        self.assertEqual(parse(head + "2 10.1.0.5/52063 config ads.example is ::"), ("10.1.0.5", "ads.example"))
        for other in ("4 10.1.0.5/43213 config nas.lan is 10.1.0.5",          # a local record
                      "1 10.1.0.5/32891 query[A] www.video.example from 10.1.0.5",
                      "3 10.1.0.5/45078 config error is REFUSED (EDE: not ready)",
                      "7 10.1.0.5/1 reply news.example is 0.0.0.0",          # an upstream answer, not ours
                      "started, version 2.91 cachesize 10000"):
            self.assertIsNone(parse(head + other), other)

        mgr = services.ServiceManager(self.dir, self.store)
        mgr.labels = {"video.example": "app-block:video"}
        seen = []
        mgr.watch_blocked(seen.append, pause=0.05)
        time.sleep(0.15)
        with open(mgr.dns_log, "a") as fh:
            fh.write(head + "1 10.1.0.5/1 query[A] cdn.video.example from 10.1.0.5\n")
            fh.write(head + "1 10.1.0.5/1 config cdn.video.example is 0.0.0.0\n")
            fh.write(head + "2 10.1.0.5/2 config cdn.video.example is ::\n")       # same device, same name
            fh.write(head + "3 10.1.0.6/3 config ads.example is 0.0.0.0\n")
            fh.write(head + "4 10.1.0.6/4 config half.example is 0.0")              # not finished yet
        time.sleep(0.3)
        self.assertEqual([(r["rule"], r["src"], r["dst"], r["action"], r["proto"]) for r in seen],
                         [("app-block:video", "10.1.0.5", "cdn.video.example", "deny", "dns"),
                          ("web-filter", "10.1.0.6", "ads.example", "deny", "dns")])
        with open(mgr.dns_log, "a") as fh:
            fh.write(".0.0\n")
        time.sleep(0.3)
        self.assertEqual(seen[-1]["dst"], "half.example")

    def test_parse_domain_lists(self):
        text = "# comment\n0.0.0.0 Bad.Example\n127.0.0.1 localhost\n||tracker.example^\nplain.example\n" \
               "not a domain!\n:: ip6.example\n1.2.3.4\nx\"; evil\n"
        self.assertEqual(feeds.parse_domains(text), ["bad.example", "ip6.example", "plain.example", "tracker.example"])

    def test_parse_address_lists_protect_private_space(self):
        text = "198.51.100.7 ; note\n203.0.113.0/24 # c\n10.0.0.0/8\n192.168.1.1\n2001:db8::1\njunk\n1.0.0.0 - 1.0.0.255\n"
        got = model.address_elements(feeds.parse_addresses(text))
        self.assertEqual(got, ["1.0.0.0/24", "198.51.100.7", "203.0.113.0/24"])

    def test_dnsmasq_config(self):
        cfg = self.full()
        self.store.save("domains", "mal", "0.0.0.0 evil.example\n0.0.0.0 ok.example\n")
        main, block = services.render_dnsmasq(cfg, self.store, "/d", "/d/block.conf")
        for line in ("interface=in0", "server=9.9.9.9", "host-record=nas.lan,10.1.0.5", "server=/ok.example/#",
                     "dhcp-range=10.1.0.100,10.1.0.200,8h", "dhcp-host=aa:bb:cc:00:00:01,10.1.0.50,printer",
                     "dhcp-option=tag:in0,option:domain-name,office.lan", "conf-file=/d/block.conf"):
            self.assertIn(line + "\n", main)
        self.assertNotIn("port=0", main)
        self.assertEqual(block, "address=/ads.example/#\naddress=/evil.example/#\n")
        cfg["dns"]["enabled"] = False
        main, block = services.render_dnsmasq(cfg, self.store, "/d", "/d/block.conf")
        self.assertIn("port=0\n", main)
        self.assertIn("dhcp-option=tag:in0,option:dns-server,9.9.9.9\n", main)  # hand out a real resolver instead
        self.assertEqual(block, "")

    def test_blocklist_in_ruleset(self):
        cfg = self.full()
        self.store.save("addresses", "drop", "203.0.113.0/24\n10.0.0.0/8\n")
        self.store.save("addresses", "country-kp", "175.45.176.0/22\n")
        text, _ = compile_ruleset(cfg, 8443, self.store)
        self.assertIn("elements = { 175.45.176.0/22, 198.51.100.0-198.51.100.6, 198.51.100.8-198.51.100.255, 203.0.113.0/24 }", text)
        self.assertLess(text.index("ip saddr @zg_block counter drop"), text.index("ct state established,related accept"))
        self.assertIn('iifname "in0" udp dport 67', text)
        self.assertIn('iifname { "in0" } meta l4proto { tcp, udp } th dport 53', text)
        cfg["blocklist"]["enabled"] = False
        self.assertNotIn("zg_block", compile_ruleset(cfg, 8443, self.store)[0])

    def test_catalogue_entries_are_usable(self):
        names = set()
        for entry in feeds.CATALOG:
            self.assertIn(entry["kind"], ("domains", "addresses"))
            self.assertIn(entry["commercial"], ("yes", "check"))
            self.assertTrue(entry["title"] and entry["publisher"] and entry["terms"])
            self.assertNotIn(entry["name"], names)
            names.add(entry["name"])
            cfg = self.full()
            feed = {"name": entry["name"], "url": entry["url"], "enabled": True}
            section = cfg["dns"]["filter"] if entry["kind"] == "domains" else cfg["blocklist"]
            section["feeds"] = [feed]
            self.assertEqual(model.validate(model.normalize(cfg))[0], [], entry["name"])

    def test_wanted_feeds(self):
        self.assertEqual(feeds.wanted(self.full()), [
            ("domains", "mal", "https://lists.example/hosts.txt"),
            ("addresses", "drop", "https://lists.example/drop.txt"),
            ("addresses", "country-kp", "https://www.ipdeny.com/ipblocks/data/aggregated/kp-aggregated.zone"),
        ])
        with self.assertRaises(model.ConfigError):
            self.store.save("domains", "../../etc/x", "a.example")

    def test_rejects_bad_service_settings(self):
        def errors(mutate):
            cfg = self.full()
            mutate(cfg)
            return " | ".join(e["message"] for e in model.validate(model.normalize(cfg))[0])
        self.assertIn("MAC address", errors(lambda c: c["dhcp"][0]["reservations"][0].update({"mac": "zz"})))
        self.assertIn("first pool address is after", errors(lambda c: c["dhcp"][0].update({"start": "10.1.0.250"})))
        self.assertIn("not a domain name", errors(lambda c: c["dns"]["filter"]["block"].append("bad/#\nserver=6.6.6.6")))
        self.assertIn("upstream server", errors(lambda c: c["dns"].update({"upstream": ["dns.example"]})))
        self.assertIn("http:// or https://", errors(lambda c: c["blocklist"]["feeds"][0].update({"url": "file:///etc/shadow"})))
        self.assertIn("two-letter", errors(lambda c: c["blocklist"].update({"countries": ["korea"]})))
        self.assertIn("local record", errors(lambda c: c["dns"]["records"].append({"name": "x y", "ip": "1.1.1.1"})))


SIG = ('alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"ET %s"; content:"%s"; %sclasstype:trojan-activity; '
       'sid:%d; rev:1; metadata:created_at 2024_01_01, signature_severity %s;)\n')


def archive(files):
    import io
    import tarfile
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            if text is None:                     # a link instead of a file
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/shadow"
                tar.addfile(info)
                continue
            info.size = len(text.encode())
            tar.addfile(info, io.BytesIO(text.encode()))
    return raw.getvalue()


class NetworkTests(unittest.TestCase):
    def net(self, interfaces, routes=(), zones=None):
        cfg = sample()
        cfg["network"] = {"interfaces": interfaces, "routes": list(routes)}
        if zones:
            cfg["zones"] = zones
        cfg = model.normalize(cfg)
        errors, warnings = model.validate(cfg)
        return cfg, " | ".join(e["message"] for e in errors), " | ".join(w["message"] for w in warnings)

    def test_address_is_carried_over_when_a_port_is_taken_from_the_system(self):
        from zonegate import netcfg
        cfg, errors, _ = self.net([{"name": "out0", "mode": "dhcp"}, {"name": "in0", "addresses": ["10.9.0.1/24"]},
                                   {"name": "out1", "mode": "dhcp", "metric": 10}, {"name": "out2", "mode": "dhcp", "metric": 20}])
        self.assertEqual(errors, "")
        links = {"out0": {"addresses": ["192.0.2.50/24"]}, "in0": {"addresses": ["10.9.0.1/24"]},
                 "out1": {"addresses": ["198.51.100.7/24"]}, "out2": {"addresses": []}}
        routes = [{"destination": "0.0.0.0/0", "gateway": "192.0.2.1", "interface": "out0"},
                  {"destination": "10.0.0.0/8", "gateway": "192.0.2.9", "interface": "out0"}]
        got = netcfg.carry_over(netcfg.entries(cfg), links, routes, {"out1"}, 1000)
        self.assertEqual(got, {"out0": {"ip": "192.0.2.50", "prefix": 24, "router": "192.0.2.1", "dns": [],
                                        "expires": 1045, "since": 1000, "provisional": True}},
                         "only a DHCP port that is new to us and has one address; it runs out by itself")

    def test_settings_are_tidied(self):
        cfg, errors, _ = self.net([
            {"name": "out0", "mode": "dhcp", "addresses": ["1.2.3.4/24"], "gateway": "1.2.3.1"},
            {"name": "in0", "addresses": "10.1.0.1/24", "default_route": True, "mtu": "1400"},
            {"name": "internet", "type": "pppoe", "parent": "dmz0", "username": " me ", "mode": "dhcp"},
            {"name": "dmz0", "mode": "none"},
        ])
        wan, lan, ppp, _ = cfg["network"]["interfaces"]
        self.assertEqual((wan["addresses"], wan["gateway"], wan["default_route"]), ([], "", True),
                         "settings of another mode are dropped")
        self.assertEqual((lan["addresses"], lan["default_route"], lan["mtu"], lan["type"]), (["10.1.0.1/24"], False, 1400, "ethernet"))
        self.assertEqual((ppp["mode"], ppp["username"], ppp["default_route"]), ("none", "me", True))
        self.assertIn("same priority as the internet connection on 'out0'", errors, "two default routes need different metrics")
        self.assertEqual(model.normalize({})["network"], {"interfaces": [], "routes": []})

    def test_mistakes_are_refused(self):
        _, errors, _ = self.net([
            {"name": "in0", "addresses": ["10.1.0.1/24", "10.3.0.0/24", "banana", "10.4.0.1"]},
            {"name": "out0", "addresses": ["10.1.0.200/24"], "gateway": "10.9.0.1"},
            {"name": "dmz0", "addresses": ["10.2.0.1/24"], "gateway": "10.2.0.1", "mtu": 100, "metric": 5},
            {"name": "in0.9", "type": "vlan", "parent": "in0", "vlan": 9, "mode": "none"},
            {"name": "in0.9b", "type": "vlan", "parent": "in0", "vlan": 9, "mode": "none"},
            {"name": "v5000", "type": "vlan", "parent": "ghost", "vlan": 5000, "mode": "none"},
            {"name": "ppp-a", "type": "pppoe", "parent": "ppp-b", "username": "x"},
            {"name": "ppp-b", "type": "pppoe", "parent": "in0.9", "username": "", "metric": 7},
            {"name": "in0", "mode": "none"},
            {"name": "way-too-long-a-name", "mode": "none"},
            {"name": "odd", "type": "bridge"},
            {"name": "empty", "mode": "static"},
        ])
        for expected in ("10.3.0.0/24 is the network or broadcast address", "must look like 192.168.1.1/24: banana",
                         "must look like 192.168.1.1/24: 10.4.0.1", "overlaps the network on interface 'in0'",
                         "gateway 10.9.0.1 is not inside", "cannot be the interface's own address",
                         "between 576 and 9000", "VLAN 9 is already defined on port 'in0'", "between 1 and 4094",
                         "its port must be one of the interfaces configured", "needs the user name", "listed twice",
                         "name must be 1-15", "type must be ethernet, vlan or pppoe", "a fixed address is needed"):
            self.assertIn(expected, errors)

        _, errors, warnings = self.net(
            [{"name": "in0", "addresses": ["10.1.0.1/24"]}, {"name": "in0.20", "type": "vlan", "parent": "in0", "vlan": 20,
                                                             "addresses": ["10.20.0.1/24"]},
             {"name": "out0", "mode": "none"}, {"name": "internet", "type": "pppoe", "parent": "out0", "username": "me"}],
            [{"destination": "10.50.0.0/16", "gateway": "10.1.0.254"}, {"destination": "10.60.0.0/16", "gateway": "172.16.0.1"}])
        self.assertEqual(errors, "")
        for expected in ("is not in a zone", "put 'internet' in the zone instead", "172.16.0.1 is not on a network"):
            self.assertIn(expected, warnings)
        self.assertNotIn("10.1.0.254", warnings)

        _, errors, _ = self.net([], [
            {"destination": "0.0.0.0/0", "gateway": "10.1.0.254"}, {"destination": "nonsense", "gateway": "10.1.0.254"},
            {"destination": "10.50.0.0/16", "gateway": "10.50.0.1"}, {"destination": "10.70.0.0/16"},
            {"destination": "10.80.0.0/16", "gateway": "10.1.0.254"}, {"destination": "10.80.0.9/16", "gateway": "10.1.0.253"},
            {"destination": "10.90.0.0/16", "gateway": "x"}])
        for expected in ("default route is set with the gateway of the internet-facing interface", "must be a network like",
                         "cannot be inside the network it leads to", "needs a gateway address", "listed twice",
                         "gateway must be an address"):
            self.assertIn(expected, errors)

    def test_what_a_provider_says_is_not_trusted(self):
        good = netcfg.parse_event("bound|wan0|198.51.100.7|24|198.51.100.1 198.51.100.2|9.9.9.9 1.1.1.1||")
        self.assertEqual((good["ip"], good["prefix"], good["router"], good["dns"], good["lease"]),
                         ("198.51.100.7", 24, ["198.51.100.1"], ["9.9.9.9", "1.1.1.1"], 0))
        self.assertEqual(netcfg.parse_event("renew|wan0|198.51.100.7|24|198.51.100.1|9.9.9.9|5|")["lease"], 60,
                         "an absurdly short lease is stretched")
        up = netcfg.parse_event("up|internet|100.64.0.10|||100.64.0.53 ||100.64.0.1")
        self.assertEqual((up["ip"], up["peer"], up["dns"]), ("100.64.0.10", "100.64.0.1", ["100.64.0.53"]))
        self.assertEqual(netcfg.parse_event("deconfig|wan0||||||")["event"], "deconfig")
        for bad in ("", "bound|wan0", "bound|wan0|not-an-ip|24||||", "bound|wan0|1.2.3.4|99||||", "bound|wan0|1.2.3.4|||||",
                    "bound|wan0|1.2.3.4|24|$(reboot)|||", "bound|wan0|1.2.3.4|24||8.8.8.8; rm -rf /||", "explode|wan0|1.2.3.4|24||||",
                    "bound||1.2.3.4|24||||", "up|internet||||||", "bound|wan0|1.2.3.4|24|||abc|", "a|b|c|d|e|f|g|h|i"):
            self.assertIsNone(netcfg.parse_event(bad), bad)

    def test_routes_follow_the_connections(self):
        cfg, errors, _ = self.net(
            [{"name": "in0", "addresses": ["10.1.0.1/24"]}, {"name": "out0", "mode": "dhcp", "metric": 10},
             {"name": "dmz0", "mode": "none"}, {"name": "internet", "type": "pppoe", "parent": "dmz0", "username": "me"},
             {"name": "spare", "addresses": ["192.0.2.2/30"], "gateway": "192.0.2.1", "metric": 20, "enabled": False}],
            [{"destination": "10.50.0.9/16", "gateway": "10.1.0.254", "metric": 3}, {"destination": "10.60.0.0/16",
                                                                                     "gateway": "10.1.0.254", "enabled": False}])
        self.assertEqual(errors, "")
        self.assertEqual(netcfg.wanted_routes(cfg, {}),
                         [{"destination": "10.50.0.0/16", "gateway": "10.1.0.254", "interface": "", "metric": 3}],
                         "no default route until a provider has answered")
        leases = {"out0": {"ip": "198.51.100.7", "prefix": 24, "router": "198.51.100.1"}, "internet": {"ip": "100.64.0.10"}}
        routes = netcfg.wanted_routes(cfg, leases)
        self.assertIn({"destination": "0.0.0.0/0", "gateway": "198.51.100.1", "interface": "out0", "metric": 10}, routes)
        self.assertIn({"destination": "0.0.0.0/0", "gateway": "", "interface": "internet", "metric": 0}, routes)
        self.assertEqual(len(routes), 3, "a switched-off interface and a switched-off route add nothing")
        self.assertEqual([e["name"] for e in netcfg.entries(cfg)], ["in0", "out0", "dmz0", "internet"],
                         "ports are set up before what runs over them")

    def test_client_commands(self):
        args = netcfg.dhcp_args(["udhcpc"], "wan0", "/x/report.sh", "fw1", "198.51.100.7")
        self.assertEqual(args[:5], ["udhcpc", "-f", "-i", "wan0", "-s"])
        self.assertIn("hostname:fw1", args)
        self.assertEqual(args[-2:], ["-r", "198.51.100.7"])
        self.assertNotIn("-R", args, "the lease is not given up when the client stops")
        entry = {"name": "internet", "parent": "wan0", "username": 'me"@isp', "mtu": 0}
        text = netcfg.pppd_options(entry, 'pa"ss\\word', "pppoe.so", "/x/ppp-up", "/x/ppp-down")
        self.assertIn('user "me\\"@isp"', text)
        self.assertIn('password "pa\\"ss\\\\word"', text)
        for line in ("plugin pppoe.so", "nic-wan0", "ifname internet", "mtu 1492", "persist", "nodefaultroute", "usepeerdns",
                     "noauth", "ip-up-script /x/ppp-up", "ip-down-script /x/ppp-down"):
            self.assertIn(line + "\n", text)
        self.assertIn("mtu 1400", netcfg.pppd_options(dict(entry, mtu=1400), "x", "pppoe.so", "/u", "/d"))
        self.assertIn('printf', netcfg.REPORT)
        self.assertNotIn("eval", netcfg.REPORT)

    def test_operating_system_is_told_to_keep_off(self):
        files = netcfg.claim_files({"wan0", "lan0.20", "lan0"})
        self.assertIn("unmanaged-devices+=interface-name:lan0;interface-name:lan0.20;interface-name:wan0\n", files[netcfg.NM_FILE])
        self.assertIn("[Match]\nName=lan0 lan0.20 wan0\n\n[Link]\nUnmanaged=yes\n", files[netcfg.NETWORKD_FILE])
        self.assertEqual(netcfg.claim_files(set()), {netcfg.NM_FILE: None, netcfg.NETWORKD_FILE: None})

        base = tempfile.mkdtemp()
        try:
            net = netcfg.Network(base, etc=os.path.join(base, "etc"), resolv=os.path.join(base, "resolv.conf"))
            net._claim({"wan0"})
            self.assertFalse(os.path.exists(os.path.join(base, "etc", netcfg.NM_FILE)),
                             "nothing is written for a network service that does not run this machine")
            path = os.path.join(base, "etc", netcfg.NETWORKD_FILE)
            os.makedirs(os.path.dirname(path))
            with open(path, "w") as fh:
                fh.write("stale")
            net._claim({"wan0"})
            with open(path) as fh:
                self.assertIn("Name=wan0", fh.read())
            net._claim(set())
            self.assertFalse(os.path.exists(path), "handing every port back removes the file")
            # Passwords live apart from the configuration, readable by root only.
            net.set_secret("internet", "s3cret")
            self.assertTrue(net.has_secret("internet"))
            self.assertEqual(os.stat(os.path.join(base, "network", "secrets.json")).st_mode & 0o777, 0o600)
            net.set_secret("internet", "")
            self.assertFalse(net.has_secret("internet"))
            # Nothing configured, now or before: the machine is left alone.
            net.apply(model.normalize(sample()))
            self.assertIsNone(net.thread)
        finally:
            shutil.rmtree(base, True)

    def test_small_packets_and_dry_run(self):
        plain = compile_ruleset(model.normalize(sample()))[0]
        self.assertNotIn("sys:fit-packet-size", plain)
        for extra in ({"name": "internet", "type": "pppoe", "parent": "out0", "username": "me"},
                      {"name": "dmz0", "addresses": ["10.2.0.1/24"], "mtu": 1400}):
            cfg, errors, _ = self.net([{"name": "out0", "mode": "none"}, extra])
            self.assertEqual(errors, "")
            text = compile_ruleset(cfg)[0]
            self.assertIn("tcp flags syn / syn,rst tcp option maxseg size set rt mtu", text)
            forward = text[text.index("hook forward priority filter"):]
            self.assertLess(forward.index("sys:fit-packet-size"), forward.index("ct state established,related accept"),
                            "answers to connection requests are adjusted too")
        status = netcfg.NoNetwork().status(cfg)
        row = next(i for i in status["interfaces"] if i["name"] == "dmz0")
        self.assertEqual((row["managed"], row["zone"]), (True, "dmz"))


class IpsTests(unittest.TestCase):
    FILES = {
        "rules/emerging-malware.rules":
            SIG % ("MALWARE critical", "aaa", "", 2000001, "Critical")
            + SIG % ("MALWARE major", "bbb", "", 2000002, "Major")
            + SIG % ("MALWARE minor", "ccc", "", 2000003, "Minor")
            + SIG % ("MALWARE helper", "ddd", "flowbits:set,ET.x; flowbits:noalert; ", 2000004, "Critical")
            + "#" + SIG % ("MALWARE unused", "eee", "", 2000005, "Critical")
            + "# just a comment\n\n",
        "rules/emerging-info.rules":
            SIG % ("INFO plain", "fff", "", 2000006, "Informational")
            + SIG % ("INFO setter", "ggg", "flowbits:set,ET.y; ", 2000007, "Informational")
            + SIG % ("INFO but rated major", "hhh", "", 2000008, "Major"),
        "rules/emerging-hunting.rules": SIG % ("HUNTING lead", "iii", "", 2000009, "Critical"),
        "rules/classification.config": "config classification: trojan-activity,A Network Trojan was detected,1\n",
        "rules/LICENSE": "text",
        "rules/sid-msg.map": "text",
    }

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.store = ips.RuleStore(self.dir, fetch=lambda url, limit: self.served(url, limit))
        self.asked = []

    def served(self, url, limit):
        self.asked.append(url)
        return archive(self.FILES)

    def cfg(self, **settings):
        cfg = sample()
        cfg["ips"] = dict({"enabled": True}, **settings)
        return model.normalize(cfg)

    def actions(self, cfg):
        text, counts = ips.build_rules(cfg, self.store)
        found = {}
        for line in text.splitlines():
            if line and not line.startswith("#"):
                found[int(ips._SID.search(line).group(1))] = line.split()[0]
        return found, counts

    def test_archive_is_unpacked_safely(self):
        self.assertEqual(self.store.files(), [])
        self.assertEqual(self.store.unpack(archive(self.FILES)), 3)
        self.assertEqual([c for c, _ in self.store.files()], ["hunting", "info", "malware"])
        self.assertTrue(self.store.classification().endswith("classification.config"))
        self.assertEqual(sorted(os.listdir(self.store.dir)),
                         [".updated", "classification.config", "emerging-hunting.rules", "emerging-info.rules",
                          "emerging-malware.rules"])
        hostile = dict(self.FILES)
        hostile.update({"../../outside.rules": SIG % ("X", "x", "", 1, "Major"),
                        "/abs.rules": SIG % ("X", "x", "", 2, "Major"),
                        "rules/link.rules": None,
                        "rules/script.sh": "#!/bin/sh\n"})
        self.assertEqual(self.store.unpack(archive(hostile)), 3, "odd paths, links and other files are not taken")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "outside.rules")))
        for bad in (b"not an archive", archive({"rules/empty.rules": "# nothing here\n"}), b""):
            with self.assertRaises(ips.IpsError):
                self.store.unpack(bad)
        self.assertEqual(len(self.store.files()), 3, "a bad download leaves the last good set in place")

    def test_download_and_daily_refresh(self):
        cfg = self.cfg()
        self.assertTrue(self.store.update(cfg, "7.0.3"))
        self.assertEqual(self.asked, ["https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"])
        self.assertFalse(self.store.update(cfg, "7.0.3"), "fresh enough: not downloaded again")
        self.assertTrue(self.store.update(cfg, "7.0.3", force=True))
        old = time.time() - 2 * 24 * 3600
        os.utime(os.path.join(self.store.dir, ".updated"), (old, old))
        self.assertTrue(self.store.update(cfg, "7.0.3"))
        self.assertFalse(self.store.update(self.cfg(enabled=False), "7.0.3", force=True), "off: nothing is fetched")

        def broken(url, limit):
            raise ips.UpdateError("could not download")
        self.store.fetch = broken
        self.assertFalse(self.store.update(cfg, "7.0.3", force=True))
        self.assertIn("could not download", self.store.error)
        self.assertEqual(len(self.store.files()), 3)

    def test_levels_decide_what_is_dropped(self):
        self.store.unpack(archive(self.FILES))
        found, counts = self.actions(self.cfg(level="monitor"))
        self.assertEqual(set(found.values()), {"alert"})
        self.assertEqual(sorted(found), [2000001, 2000002, 2000003, 2000004, 2000007, 2000008, 2000009, 9900001])
        self.assertEqual((counts["loaded"], counts["blocking"], counts["skipped"]), (7, 0, 1))
        self.assertNotIn(2000005, found, "signatures the publisher ships switched off stay off")
        self.assertNotIn(2000006, found, "informational signatures are left out")
        self.assertIn(2000007, found, "unless another signature depends on what they record")

        found, counts = self.actions(self.cfg(level="critical"))
        dropped = sorted(sid for sid, action in found.items() if action == "drop")
        self.assertEqual(dropped, [2000001, 9900001])
        self.assertEqual(found[2000004], "alert", "a silent helper is never turned into a drop")
        self.assertEqual(found[2000009], "alert", "analyst leads are never dropped by a level")
        self.assertEqual(counts["blocking"], 1)

        found, _ = self.actions(self.cfg(level="major"))
        self.assertEqual(sorted(sid for sid, action in found.items() if action == "drop"),
                         [2000001, 2000002, 9900001])
        self.assertEqual(found[2000008], "alert", "the info group is never dropped by a level")

    def test_exceptions_and_own_signatures(self):
        self.store.unpack(archive(self.FILES))
        own = ('drop tcp any any -> any any (msg:"mine"; content:"zzz"; sid:9000001; rev:1;)\n'
               '# a note\n'
               'alert tcp any any -> any any (msg:"clash"; content:"zzz"; sid:2000002; rev:1;)\n'
               'alert tcp any any -> any any (msg:"ignored"; content:"zzz"; sid:9000002; rev:1;)')
        cfg = self.cfg(level="critical", ignore=[{"sid": 2000001, "note": "false alarm"}, {"sid": 9000002}],
                       block=[{"sid": 2000003}, {"sid": 2000006}, {"sid": 2000004}], informational=True, custom=own)
        self.assertEqual(model.validate(cfg)[0], [])
        found, counts = self.actions(cfg)
        self.assertNotIn(2000001, found)
        self.assertNotIn(9000002, found)
        self.assertEqual((found[2000003], found[2000006], found[9000001]), ("drop", "drop", "drop"))
        self.assertEqual(found[2000004], "alert", "even a forced block leaves a silent helper alone")
        self.assertEqual(counts["ignored"], 2)
        text = ips.build_rules(cfg, self.store)[0]
        self.assertEqual(text.count("sid:2000002;"), 1, "a number is only ever loaded once")
        self.assertIn('msg:"ET MALWARE major"', text)

    def test_blocked_applications_become_signatures(self):
        cfg = self.cfg()
        cfg["applications"] = [{"name": "video", "domains": ["Video.Example", "vid.example"]}]
        cfg["dns"]["filter"]["block_apps"] = ["video"]
        rules = ips.app_block_rules(model.normalize(cfg))
        self.assertEqual(len(rules), 6)
        self.assertIn('alert tls any any -> any any (msg:"Blocked application: video"; flow:to_server; tls.sni; '
                      'dotprefix; content:".vid.example"; endswith; nocase; nfq_set_mark:0x40000000/0x40000000;', rules[0])
        self.assertTrue(rules[1].startswith("alert http ") and "nocase" not in rules[1])
        self.assertTrue(rules[2].startswith("drop quic ") and "nfq_set_mark" not in rules[2])
        self.assertEqual(len({ips._SID.search(r).group(1) for r in rules}), 6)
        self.assertEqual(ips.build_rules(model.normalize(cfg), self.store)[1]["applications"], 6)

    def test_engine_configuration(self):
        text = ips.render_config(self.cfg(home=["192.168.5.9/24", "10.0.0.0/8"]), "/r", "/l", "/c/classification.config")
        self.assertIn('HOME_NET: "[192.168.5.0/24,10.0.0.0/8]"', text)
        self.assertIn("default-rule-path: /r", text)
        self.assertIn("exception-policy: ignore", text)
        self.assertIn("fail-open: yes", text)
        strict = ips.render_config(self.cfg(on_failure="block"), "/r", "/l", "/c")
        self.assertIn("exception-policy: drop-flow", strict)
        self.assertIn("fail-open: no", strict)

    def test_events_become_threat_records(self):
        event = {"event_type": "alert", "src_ip": "10.1.0.5", "src_port": 40000, "dest_ip": "203.0.113.9",
                 "dest_port": 443, "proto": "TCP", "app_proto": "tls", "tls": {"sni": "bad.example"},
                 "alert": {"action": "blocked", "signature_id": 2000001, "signature": "ET MALWARE critical",
                           "category": "A Network Trojan was detected", "severity": 1,
                           "metadata": {"signature_severity": ["Critical"]}}}
        got = ips.event_record(event)
        self.assertEqual((got["action"], got["sid"], got["severity"], got["src"], got["dport"], got["proto"],
                          got["detail"]), ("blocked", 2000001, "Critical", "10.1.0.5", 443, "tcp", "bad.example"))
        event["alert"].update(action="allowed", metadata={"signature_severity": ["Informational"]})
        self.assertIsNone(ips.event_record(event))
        self.assertEqual(ips.event_record(event, informational=True)["action"], "detected")
        event["alert"]["action"] = "blocked"
        self.assertEqual(ips.event_record(event)["action"], "blocked", "whatever was blocked is always shown")
        event["alert"] = {"action": "allowed", "signature_id": ips.APP_SID_BASE + 1, "signature": "Blocked application: video"}
        event["http"] = {"hostname": "cdn.video.example", "url": "/watch"}
        got = ips.event_record(event)
        self.assertEqual((got["action"], got["detail"], got["severity"]), ("blocked", "cdn.video.example/watch", "Low"))
        for junk in ({"event_type": "stats"}, {}, [], "text", {"event_type": "alert", "alert": "x"}):
            ips.event_record(junk)   # never raises
        self.assertEqual(ips.summarise([])["total"], 0)
        rows = [dict(got, action="blocked"), dict(got, action="detected", src="10.1.0.6")]
        self.assertEqual((ips.summarise(rows)["blocked"], ips.summarise(rows)["detected"]), (1, 1))

    def test_settings_are_checked(self):
        bad = self.cfg(level="everything", on_failure="shrug", zones=["nowhere"], home=["300.1.1.1/8"],
                       rules_url="ftp://x", ignore=[{"sid": 0}], block=[{"sid": 5}, {"sid": 5}],
                       custom="alert tcp any any -> any any (msg:\"no number\";)")
        errors = [e["message"] for e in model.validate(bad)[0]]
        self.assertEqual(len(errors), 8, errors)
        warnings = [w["message"] for w in model.validate(self.cfg(on_failure="block"))[1]]
        self.assertTrue(any("stops whenever the inspection engine is not running" in w for w in warnings))
        self.assertEqual(model.validate(self.cfg())[0], [])
        self.assertEqual(model.normalize(sample())["ips"]["enabled"], False)

    def test_traffic_is_handed_to_the_engine(self):
        text, _ = compile_ruleset(self.cfg(), inspect_queues=[80, 81, 82, 83])
        self.assertIn("chain inspect {\n        type filter hook forward priority 10; policy accept;\n"
                      '        counter queue flags bypass,fanout to 80-83 comment "sys:inspect"', text)
        self.assertIn('meta mark & 0x40000000 == 0x40000000 counter jump zg_reject comment "sys:app-refused"', text)
        self.assertLess(text.index("chain forward"), text.index("chain inspect"))
        strict, _ = compile_ruleset(self.cfg(on_failure="block", zones=["outside"]), inspect_queues=[80])
        self.assertIn('iifname { "out0" } counter queue to 80 comment "sys:inspect"', strict)
        self.assertIn('oifname { "out0" } counter queue to 80 comment "sys:inspect"', strict)
        self.assertNotIn("bypass", strict)
        self.assertNotIn("chain inspect", compile_ruleset(self.cfg(), inspect_queues=None)[0],
                         "left out when the operator supplies the hand-off rule")
        self.assertNotIn("queue", compile_ruleset(self.cfg(enabled=False), inspect_queues=[80])[0])

    def test_dry_run_engine_reports_counts(self):
        self.store.unpack(archive(self.FILES))
        engine = Engine(self.dir, DryRunBackend(), services=services.NoServices(self.dir, self.store))
        engine.set_candidate(self.cfg(level="major"))
        engine.commit()
        status = engine.services.ips.status()
        self.assertEqual((status["state"], status["signatures"]["loaded"], status["signatures"]["blocking"]),
                         ("off", 7, 2))
        self.assertIn("chain inspect", engine.backend.applied)


class VpnTests(unittest.TestCase):
    def test_x25519_rfc7748_vector(self):
        private = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        self.assertEqual(vpn.x25519(private).hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

    def test_keypair_and_profile(self):
        private, public = vpn.generate_keypair()
        self.assertTrue(model.WG_KEY_RE.match(private) and model.WG_KEY_RE.match(public))
        self.assertEqual(vpn.public_from_private(private), public)
        settings = model.normalize({"vpn": {"enabled": True, "endpoint": "vpn.example.com", "port": 51000,
                                            "address": "10.99.0.1/29", "client_dns": "10.99.0.1",
                                            "client_routes": ["10.1.0.0/24", "10.2.0.0/24"]}})["vpn"]
        self.assertEqual(vpn.next_free_address(settings), "10.99.0.2")
        settings["peers"] = [{"name": "u%d" % i, "public_key": public, "address": "10.99.0.%d" % i, "enabled": True}
                             for i in range(2, 7)]
        self.assertIsNone(vpn.next_free_address(settings), "a /29 holds five users")
        profile = vpn.client_profile(settings, "SERVERPUB", private, "10.99.0.2")
        for line in ("Address = 10.99.0.2/32", "DNS = 10.99.0.1", "PublicKey = SERVERPUB",
                     "Endpoint = vpn.example.com:51000", "AllowedIPs = 10.1.0.0/24, 10.2.0.0/24"):
            self.assertIn(line + "\n", profile)

    def test_vpn_validation_and_firewall_rule(self):
        cfg = sample()
        _, public = vpn.generate_keypair()
        cfg["zones"].append({"name": "vpn", "interfaces": ["wg0"]})
        cfg["vpn"] = {"enabled": True, "endpoint": "198.51.100.1", "peers": [
            {"name": "alice", "public_key": public, "address": "10.99.0.2"}]}
        cfg = model.normalize(cfg)
        self.assertEqual(model.validate(cfg), ([], []))
        self.assertIn('udp dport 51820 counter accept comment "sys:vpn"', compile_ruleset(cfg, 8443)[0])
        for change, text in (({"address": "10.99.0.1"}, "VPN network"), ({"public_key": "short"}, "invalid public key"),
                             ({"address": "10.50.0.2"}, "inside the VPN network")):
            bad = model.clone(cfg)
            bad["vpn"]["peers"][0].update(change)
            self.assertIn(text, " ".join(e["message"] for e in model.validate(bad)[0]))


class MatcherTests(unittest.TestCase):
    def run_trace(self, **kw):
        base = {"from": "inside", "to": "outside", "source": "10.1.0.10", "destination": "198.51.100.7",
                "protocol": "tcp", "port": 443}
        base.update(kw)
        return trace(sample(), base)

    def test_allowed_with_source_nat(self):
        r = self.run_trace()
        self.assertEqual((r["verdict"], r["rule"]), ("allow", "web-out"))
        self.assertTrue(any("Source NAT: rule 'internet'" in s for s in r["steps"]))

    def test_default_deny(self):
        self.assertEqual(self.run_trace(port=22)["rule"], "cross-zone-default")
        self.assertEqual(self.run_trace(source="10.9.9.9")["verdict"], "deny")

    def test_same_zone_default_allow(self):
        r = self.run_trace(to="inside", destination="10.1.0.20", port=22)
        self.assertEqual((r["verdict"], r["rule"]), ("allow", "same-zone-default"))

    def test_destination_nat_then_policy(self):
        r = self.run_trace(**{"from": "outside", "to": "dmz", "source": "198.51.100.7",
                              "destination": "203.0.113.1", "port": 8080})
        self.assertEqual((r["verdict"], r["rule"]), ("allow", "publish-web"))
        self.assertEqual(r["final"], {"destination": "10.2.0.10", "port": 80})

    def test_bad_input(self):
        with self.assertRaises(model.ConfigError):
            self.run_trace(source="not-an-ip")
        with self.assertRaises(model.ConfigError):
            self.run_trace(**{"from": "mars"})


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.backend = DryRunBackend()
        self.engine = Engine(self.dir, self.backend)

    def test_commit_persists_and_versions(self):
        self.engine.set_candidate(sample())
        self.assertTrue(self.engine.pending())
        self.engine.commit("admin", "first")
        self.assertFalse(self.engine.pending())
        self.assertIn("rule:web-out", self.backend.applied)
        self.assertEqual(self.engine.versions()[0]["comment"], "first")
        again = Engine(self.dir, DryRunBackend())
        self.assertEqual(again.running, self.engine.running)
        self.assertTrue(again.boot())

    def test_invalid_candidate_is_never_applied(self):
        cfg = sample()
        cfg["security_rules"][0]["from"] = ["nowhere"]
        self.engine.set_candidate(cfg)
        with self.assertRaises(CommitError):
            self.engine.commit("admin")
        self.assertEqual(self.backend.applied, "")

    def test_unconfirmed_commit_rolls_back(self):
        self.engine.set_candidate(sample())
        self.engine.commit("admin", "base")
        cfg = sample()
        cfg["security_rules"].append({"name": "extra", "from": ["dmz"], "to": ["outside"], "action": "allow"})
        self.engine.set_candidate(cfg)
        self.engine.commit("admin", "trial", confirm_seconds=1)
        self.assertIn("rule:extra", self.backend.applied)
        with self.assertRaises(CommitError):
            self.engine.commit("admin", "second while waiting")
        time.sleep(1.6)
        self.assertNotIn("rule:extra", self.backend.applied)
        self.assertIsNone(self.engine.provisional)
        self.assertTrue(self.engine.pending())  # the edit is kept for fixing
        self.assertEqual(len(self.engine.versions()), 1)

    def test_confirmed_commit_stays(self):
        self.engine.set_candidate(sample())
        self.engine.commit("admin", "trial", confirm_seconds=1)
        self.engine.confirm("admin")
        time.sleep(1.4)
        self.assertIn("rule:web-out", self.backend.applied)
        self.assertEqual(Engine(self.dir, DryRunBackend()).running, self.engine.running)

    def test_diff_and_load_version(self):
        self.engine.set_candidate(sample())
        self.engine.commit("admin", "v1")
        cfg = sample()
        cfg["security_rules"].reverse()
        del cfg["addresses"][1]
        cfg["security_rules"][1]["source"] = ["any"]
        self.engine.set_candidate(cfg)
        kinds = {(c["kind"], c["what"]) for c in self.engine.diff()["changes"]}
        self.assertIn(("reordered", "Security rule order"), kinds)
        self.assertIn(("removed", "Address"), kinds)
        self.engine.load_version(1)
        self.assertFalse(self.engine.pending())


class AuthTests(unittest.TestCase):
    def test_hash_roundtrip(self):
        record = hash_password("correct horse battery")
        self.assertTrue(verify_password("correct horse battery", record))
        self.assertFalse(verify_password("wrong", record))

    def test_login_lockout(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        auth = Auth(d)
        first = auth.ensure_admin()
        self.assertIsNone(auth.ensure_admin())
        self.assertEqual(os.stat(os.path.join(d, "users.json")).st_mode & 0o777, 0o600)
        for _ in range(5):
            self.assertIsNone(auth.login("admin", "nope", "1.2.3.4")[0])
        token, problem, _ = auth.login("admin", first, "1.2.3.4")
        self.assertIsNone(token)
        self.assertIn("too many", problem)
        token = auth.login("admin", first, "5.6.7.8")[0]
        self.assertTrue(auth.session(token))
        auth.logout(token)
        self.assertIsNone(auth.session(token))

    def test_totp_rfc6238_vector(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32 of "12345678901234567890"
        self.assertEqual(totp_code(secret, 59 // 30), "287082")
        self.assertEqual(totp_code(secret, 1111111109 // 30), "081804")
        self.assertEqual(totp_match(secret, "287 082", now=59), 1)
        self.assertEqual(totp_match(secret, "287082", now=89), 1, "one step of clock drift is tolerated")
        self.assertIsNone(totp_match(secret, "287082", now=200))
        self.assertIsNone(totp_match(secret, "abc", now=59))

    def test_two_factor_login_and_replay(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        auth = Auth(d)
        password = auth.ensure_admin()
        token = auth.login("admin", password, "c")[0]
        secret = auth.totp_begin(token)
        self.assertIn("not right", auth.totp_enable(token, "000000") if totp_code(secret, int(time.time() // 30)) != "000000" else "not right")
        step = int(time.time() // 30)
        self.assertEqual(auth.totp_enable(token, totp_code(secret, step)), "")
        self.assertEqual(auth.login("admin", password, "c"), (None, "enter the code from your authenticator app", True))
        self.assertEqual(auth.login("admin", "wrong-password", "c", totp_code(secret, step + 1))[2], False,
                         "a wrong password never reveals that a code is needed")
        self.assertIsNone(auth.login("admin", password, "c", totp_code(secret, step))[0], "the enrolment code cannot be reused")
        good = totp_code(secret, step + 1)
        self.assertTrue(auth.login("admin", password, "c", good)[0])
        self.assertIsNone(auth.login("admin", password, "c", good)[0], "a code works only once")
        self.assertTrue(Auth(d).list()[0]["two_factor"], "two-factor survives a restart")

    def test_account_rules(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        auth = Auth(d)
        auth.ensure_admin()
        self.assertIn("user name", auth.create("Bad Name", "long-enough-pw", "admin"))
        self.assertIn("at least 10", auth.create("viewer", "short", "readonly"))
        self.assertIn("role must be", auth.create("viewer", "long-enough-pw", "root"))
        self.assertEqual(auth.create("viewer", "long-enough-pw", "readonly"), "")
        self.assertIn("already exists", auth.create("viewer", "long-enough-pw", "readonly"))
        self.assertIn("last administrator", auth.update("admin", role="readonly"))
        self.assertIn("your own account", auth.delete("admin", "admin"))
        self.assertIn("last administrator", auth.delete("admin", "viewer"))
        token = auth.login("viewer", "long-enough-pw", "c")[0]
        self.assertEqual(auth.session(token)["role"], "readonly")
        self.assertEqual(auth.update("viewer", role="admin"), "")
        self.assertIsNone(auth.session(token), "changing an account signs it out")
        self.assertEqual(auth.delete("admin", "viewer"), "")
        self.assertEqual([a["name"] for a in auth.list()], ["viewer"])


class LogDecodeTests(unittest.TestCase):
    def test_decode_tcp_packet(self):
        ip = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 1, 0, 10, 203, 0, 113, 50])
        tcp = (51000).to_bytes(2, "big") + (443).to_bytes(2, "big") + b"\0" * 16
        rec = decode_packet({A_PREFIX: b"ZG|web-out|allow \0", A_PAYLOAD: ip + tcp})
        self.assertEqual((rec["rule"], rec["action"], rec["proto"]), ("web-out", "allow", "tcp"))
        self.assertEqual((rec["src"], rec["dst"], rec["sport"], rec["dport"]), ("10.1.0.10", "203.0.113.50", 51000, 443))
        self.assertIsNone(decode_packet({A_PREFIX: b"other", A_PAYLOAD: ip}))


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.engine = Engine(cls.dir, DryRunBackend(), identity=Identity(cls.dir))
        cls.auth = Auth(cls.dir)
        cls.password = cls.auth.ensure_admin()
        from zonegate.updater import Updater
        cls.httpd = build_server(cls.engine, cls.auth, TrafficLog(73), "127.0.0.1", 0,
                                 updater=Updater(cls.dir, cls.dir))
        cls.base = "http://127.0.0.1:%d" % cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.dir, True)

    def call(self, method, path, body=None, cookie="", csrf=""):
        req = urllib.request.Request(self.base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        if cookie:
            req.add_header("Cookie", cookie)
        if csrf:
            req.add_header("X-ZG-CSRF", csrf)
        try:
            with urllib.request.urlopen(req, timeout=5) as res:
                return res.status, json.loads(res.read() or b"{}"), res.headers
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}"), exc.headers

    def login(self):
        status, data, headers = self.call("POST", "/api/login", {"username": "admin", "password": self.password})
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        return cookie, data["csrf"]

    def test_requires_login(self):
        for path in ("/api/status", "/api/config", "/api/logs", "/api/ruleset"):
            self.assertEqual(self.call("GET", path)[0], 401)
        self.assertEqual(self.call("POST", "/api/commit", {})[0], 401)
        self.assertEqual(self.call("POST", "/api/login", {"username": "admin", "password": "bad"})[0], 401)

    def test_catalogue_route(self):
        cookie, _ = self.login()
        status, data, _ = self.call("GET", "/api/feeds/catalog", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertTrue(any(c["name"] == "feodo-tracker" for c in data["catalog"]))

    def test_read_only_information_routes(self):
        cookie, _ = self.login()
        for path, key in (("/api/insights", "total"), ("/api/health", "memory_total"), ("/api/apps/catalog", "catalog"),
                          ("/api/users/status", "users"), ("/api/update", "version")):
            status, data, _ = self.call("GET", path, cookie=cookie)
            self.assertEqual(status, 200, path)
            self.assertIn(key, data)
        names = [a["name"] for a in self.call("GET", "/api/apps/catalog", cookie=cookie)[1]["catalog"]]
        self.assertEqual(len(names), len(set(names)))
        cfg = sample()
        cfg["applications"] = self.call("GET", "/api/apps/catalog", cookie=cookie)[1]["catalog"]
        self.assertEqual(model.validate(model.normalize(cfg))[0], [], "every catalogue application is usable")

    def test_intrusion_prevention_routes(self):
        for path in ("/api/ips", "/api/threats"):
            self.assertEqual(self.call("GET", path)[0], 401, path)
        cookie, csrf = self.login()
        status, data, _ = self.call("GET", "/api/ips", cookie=cookie)
        self.assertEqual(status, 200)
        for key in ("installed", "state", "signatures", "updated", "enabled", "self_test_path", "memory_total"):
            self.assertIn(key, data)
        self.assertEqual(data["state"], "off")
        status, data, _ = self.call("GET", "/api/threats?limit=5&q=x", cookie=cookie)
        self.assertEqual((status, data["records"]), (200, []))
        self.assertIn("total", data["summary"])
        self.assertEqual(self.call("POST", "/api/ips/update", {}, cookie=cookie)[0], 403, "needs the CSRF token")
        status, data, _ = self.call("POST", "/api/ips/update", {}, cookie=cookie, csrf=csrf)
        self.assertEqual(status, 400, "nothing to download while it is switched off")

    def test_network_routes(self):
        self.assertEqual(self.call("GET", "/api/network")[0], 401)
        cookie, csrf = self.login()
        status, data, _ = self.call("GET", "/api/network", cookie=cookie)
        self.assertEqual(status, 200)
        for key in ("interfaces", "routes", "route_errors", "dns", "os_manager", "tools"):
            self.assertIn(key, data)
        for body in ({"name": "internet", "password": ""}, {"name": "bad name!", "password": "x"},
                     {"name": "internet", "password": "line\nbreak"}):
            self.assertEqual(self.call("POST", "/api/network/password", body, cookie, csrf)[0], 400, body)
        self.assertEqual(self.call("POST", "/api/network/password", {"name": "internet", "password": "s3cret"}, cookie, csrf)[0], 200)
        cfg = sample()
        cfg["network"] = {"interfaces": [{"name": "out0", "type": "ethernet", "mode": "none"},
                                         {"name": "internet", "type": "pppoe", "parent": "out0", "username": "me"}]}
        status, data, _ = self.call("PUT", "/api/config/candidate", cfg, cookie, csrf)
        self.assertEqual((status, data["errors"]), (200, []))
        self.assertNotIn("s3cret", json.dumps(data))
        names = [i["name"] for i in self.call("GET", "/api/interfaces", cookie=cookie)[1]["interfaces"]]
        self.assertIn("internet", names, "an interface the draft will create can be put in a zone")
        row = next(i for i in self.call("GET", "/api/network?which=candidate", cookie=cookie)[1]["interfaces"]
                   if i["name"] == "internet")
        self.assertEqual((row["kind"], row["managed"], row["has_password"], row["present"]), ("pppoe", True, True, False))
        changes = self.call("GET", "/api/diff", cookie=cookie)[1]["changes"]
        self.assertIn({"kind": "added", "what": "Interface", "name": "internet"}, changes)
        self.assertEqual(self.call("POST", "/api/revert", {}, cookie, csrf)[0], 200)

    def test_csrf_required_for_writes(self):
        cookie, csrf = self.login()
        self.assertEqual(self.call("POST", "/api/revert", {}, cookie)[0], 403)
        self.assertEqual(self.call("POST", "/api/revert", {}, cookie, "wrong")[0], 403)
        self.assertEqual(self.call("POST", "/api/revert", {}, cookie, csrf)[0], 200)

    def test_edit_commit_flow(self):
        cookie, csrf = self.login()
        status, data, _ = self.call("PUT", "/api/config/candidate", sample(), cookie, csrf)
        self.assertEqual((status, data["errors"]), (200, []))
        self.assertTrue(self.call("GET", "/api/status", cookie=cookie)[1]["pending"])
        status, data, _ = self.call("POST", "/api/test", {"from": "inside", "to": "outside", "source": "10.1.0.10",
                                                          "destination": "8.8.8.8", "protocol": "tcp", "port": 443},
                                    cookie, csrf)
        self.assertEqual((status, data["rule"]), (200, "web-out"))
        self.assertEqual(self.call("POST", "/api/commit", {"comment": "api"}, cookie, csrf)[0], 200)
        self.assertFalse(self.call("GET", "/api/status", cookie=cookie)[1]["pending"])
        self.assertIn("rule:web-out", self.call("GET", "/api/ruleset", cookie=cookie)[1]["text"])
        bad = sample()
        bad["security_rules"][0]["to"] = ["nowhere"]
        self.call("PUT", "/api/config/candidate", bad, cookie, csrf)
        status, data, _ = self.call("POST", "/api/commit", {}, cookie, csrf)
        self.assertEqual(status, 400)
        self.assertTrue(data["errors"])
        self.call("POST", "/api/revert", {}, cookie, csrf)

    def test_read_only_account_cannot_change_anything(self):
        cookie, csrf = self.login()
        self.assertEqual(self.call("POST", "/api/admins", {"name": "viewer", "password": "viewer-password", "role": "readonly"},
                                   cookie, csrf)[0], 200)
        status, data, headers = self.call("POST", "/api/login", {"username": "viewer", "password": "viewer-password"})
        self.assertEqual((status, data["role"]), (200, "readonly"))
        vcookie, vcsrf = headers["Set-Cookie"].split(";")[0], data["csrf"]
        self.assertEqual(self.call("GET", "/api/config", cookie=vcookie)[0], 200)
        for method, path, body in (("PUT", "/api/config/candidate", sample()), ("POST", "/api/commit", {}),
                                   ("POST", "/api/revert", {}), ("POST", "/api/vpn/users", {"name": "x"}),
                                   ("POST", "/api/network/password", {"name": "internet", "password": "x"}),
                                   ("POST", "/api/feeds/upload", {"kind": "domains", "name": "x", "text": "a.example"}),
                                   ("POST", "/api/admins", {"name": "evil", "password": "evil-password", "role": "admin"}),
                                   ("POST", "/api/admins/delete", {"name": "admin"})):
            self.assertEqual(self.call(method, path, body, vcookie, vcsrf)[0], 403, path)
        self.assertEqual(self.call("GET", "/api/admins", cookie=vcookie)[0], 403)
        self.assertEqual(self.call("POST", "/api/test", {"from": "x", "to": "y"}, vcookie, vcsrf)[0], 400)  # allowed, bad input
        self.assertEqual(self.call("POST", "/api/admins/delete", {"name": "viewer"}, cookie, csrf)[0], 200)
        self.assertEqual(self.call("GET", "/api/config", cookie=vcookie)[0], 401, "a deleted account is signed out")

    def test_static_and_headers(self):
        with urllib.request.urlopen(self.base + "/", timeout=5) as res:
            self.assertIn("default-src 'self'", res.headers["Content-Security-Policy"])
            self.assertIn(b"product-name", res.read())
        status, data, _ = self.call("GET", "/api/brand")
        self.assertEqual((status, data["product"]), (200, "ZoneGate"))
        self.assertEqual(self.call("GET", "/../../etc/passwd")[0], 404)
        self.assertEqual(self.call("GET", "/api/nope")[0], 401)


if __name__ == "__main__":
    unittest.main()
