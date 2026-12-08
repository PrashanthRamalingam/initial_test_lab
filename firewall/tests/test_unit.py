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

from zonegate import feeds, model, services, vpn  # noqa: E402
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
