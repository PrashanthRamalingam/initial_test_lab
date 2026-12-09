"""Live test of the network settings: addresses, routes, DHCP, VLANs, PPPoE.

Three isolated network stacks on this machine:

    office PC 10.1.0.10 --[lan0]  firewall  [wan0]-- "provider" 198.51.100.1

The firewall starts with only lan0 addressed (as an operating system would
leave it); everything else is then set through the web interface's API, the
way an administrator would, and checked with real connections.

Needs Linux, root, nftables, iproute2, dnsmasq and udhcpc:

    sudo python3 -m unittest tests.test_network

The VLAN part runs only where the kernel has VLAN support.  The PPPoE part
needs kernel PPPoE, the ppp and pppoe packages, and ZG_TEST_PPPOE=1, because
it has to add a test account to /etc/ppp/chap-secrets (it removes it again).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from tests.test_integration import API, CLIENT, PY, ROOT, SERVER, sh

NS = {"lan": "zgn-lan", "fw": "zgn-fw", "isp": "zgn-isp"}
PORT = 8443
TEST_ACCOUNT = '"zgtest" * "zgsecret" *\n'
SLOW = float(os.environ.get("ZG_TEST_SLOW", "1"))  # raise on a slow machine: every wait is multiplied by it
PROBE = "import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)"


def read(path):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return ""


def ns(name, *cmd, **kw):
    return subprocess.run(["ip", "netns", "exec", NS[name]] + list(cmd), capture_output=True, text=True, **kw)


def base_config():
    return {
        "system": {"hostname": "nettest", "mgmt": {"allow_zones": ["inside"], "allow_sources": ["any"]}},
        "zones": [{"name": "inside", "interfaces": ["lan0"]}, {"name": "outside", "interfaces": ["wan0"]},
                  {"name": "guests", "interfaces": []}],
        "security_rules": [
            {"name": "office-out", "from": ["inside"], "to": ["outside"], "service": ["tcp/80", "tcp/22"], "action": "allow"},
            {"name": "guests-out", "from": ["guests"], "to": ["outside"], "service": ["tcp/80"], "action": "allow"},
        ],
        "nat_rules": [{"name": "internet", "type": "source", "from": ["any"], "to": ["outside"]}],
        "dns": {"upstream": ["198.51.100.99"]},
    }


def vlan_support():
    probe = "zgnprobe"
    sh("ip", "link", "del", probe, check=False)
    if sh("ip", "link", "add", probe, "type", "veth", "peer", "name", probe + "p", check=False).returncode:
        return False
    ok = sh("ip", "link", "add", "link", probe, "name", probe + ".5", "type", "vlan", "id", "5", check=False).returncode == 0
    sh("ip", "link", "del", probe, check=False)
    return ok


def pppoe_support():
    if os.environ.get("ZG_TEST_PPPOE") != "1" or not shutil.which("pppd") or not shutil.which("pppoe-server"):
        return False
    sh("modprobe", "pppoe", check=False)
    return os.path.exists("/dev/ppp")


@unittest.skipUnless(
    sys.platform == "linux" and os.geteuid() == 0 and all(shutil.which(t) for t in ("nft", "ip", "dnsmasq", "udhcpc")),
    "needs Linux, root, nftables, iproute2, dnsmasq and udhcpc",
)
class LiveNetworkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.procs = []
        cls.fw = None
        cls.dir = tempfile.mkdtemp()
        cls.resolv = os.path.join(cls.dir, "resolv.conf")
        cls.teardown_net()
        for name in NS.values():
            sh("ip", "netns", "add", name)
            sh("ip", "-n", name, "link", "set", "lo", "up")
        sh("ip", "link", "add", "c0", "netns", NS["lan"], "type", "veth", "peer", "name", "lan0", "netns", NS["fw"])
        sh("ip", "link", "add", "e0", "netns", NS["isp"], "type", "veth", "peer", "name", "wan0", "netns", NS["fw"])
        sh("ip", "-n", NS["lan"], "addr", "add", "10.1.0.10/24", "dev", "c0")
        sh("ip", "-n", NS["lan"], "link", "set", "c0", "up")
        sh("ip", "-n", NS["lan"], "route", "add", "default", "via", "10.1.0.1")
        sh("ip", "-n", NS["lan"], "addr", "add", "10.77.0.1/32", "dev", "lo")  # a network "behind" the office PC
        sh("ip", "-n", NS["fw"], "addr", "add", "10.1.0.1/24", "dev", "lan0")
        sh("ip", "-n", NS["fw"], "link", "set", "lan0", "up")
        sh("ip", "-n", NS["isp"], "addr", "add", "198.51.100.1/24", "dev", "e0")
        sh("ip", "-n", NS["isp"], "link", "set", "e0", "up")
        sh("ip", "netns", "exec", NS["fw"], "sysctl", "-qw", "net.ipv4.ip_forward=1")
        with open(os.path.join(cls.dir, "running.json"), "w") as fh:
            json.dump(base_config(), fh)
        for name, ports in (("isp", ["80", "22"]), ("lan", ["80"])):
            cls.procs.append(subprocess.Popen(["ip", "netns", "exec", NS[name], PY, "-c", SERVER, name] + ports))
        cls.log = open(os.path.join(cls.dir, "daemon.log"), "w")
        try:
            cls.start()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def start(cls):
        cls.fw = subprocess.Popen(
            ["ip", "netns", "exec", NS["fw"], PY, "-m", "zonegate", "--data", cls.dir, "run",
             "--listen", "0.0.0.0:%d" % PORT, "--insecure-http", "--resolv-conf", cls.resolv],
            cwd=ROOT, stdout=cls.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 30 * SLOW
        while time.time() < deadline:
            text = read(os.path.join(cls.dir, "daemon.log"))
            if "password:" in text:
                cls.password = text.split("password:")[1].split()[0]
            if getattr(cls, "password", None) and cls.reachable():
                return
            time.sleep(0.3)
        raise RuntimeError("firewall did not start:\n" + text)

    @classmethod
    def reachable(cls):
        """True when the web interface answers the office PC."""
        out = ns("lan", PY, "-c", API, "http://10.1.0.1:%d" % PORT, json.dumps(
            [["POST", "/api/login", {"username": "admin", "password": cls.password}]])).stdout
        try:
            return json.loads(out)[0][0] == 200
        except (ValueError, IndexError):
            return False

    @classmethod
    def stop(cls):
        cls.fw.terminate()
        cls.fw.wait(timeout=10)

    @classmethod
    def teardown_net(cls):
        for name in NS.values():
            sh("ip", "netns", "del", name, check=False)

    @classmethod
    def tearDownClass(cls):
        for proc in cls.procs + [cls.fw]:
            if proc and proc.poll() is None:
                proc.terminate()
        for proc in cls.procs + [cls.fw]:
            if proc:
                proc.wait(timeout=10)
        cls.log.close()
        cls.teardown_net()
        shutil.rmtree(cls.dir, True)

    # -- helpers ---------------------------------------------------------------
    def connect(self, origin, host, port, source=None):
        return ns(origin, PY, "-c", CLIENT, host, str(port), *([source] if source else [])).stdout.strip()

    def api(self, steps):
        login = [["POST", "/api/login", {"username": "admin", "password": self.password}]]
        out = ns("lan", PY, "-c", API, "http://10.1.0.1:%d" % PORT, json.dumps(login + steps)).stdout
        return json.loads(out)[1:]

    def config(self):
        return self.api([["GET", "/api/config", None]])[0][1]

    def apply(self, change, trial=0):
        cfg = self.config()
        change(cfg)
        put, commit = self.api([["PUT", "/api/config/candidate", cfg],
                                ["POST", "/api/commit", {"confirm_seconds": trial}]])
        self.assertEqual((put[0], put[1].get("errors")), (200, []), put)
        return commit

    def applied(self, change):
        commit = self.apply(change)
        self.assertEqual(commit[0], 200, commit)
        return commit[1]

    def status(self):
        return self.api([["GET", "/api/network", None]])[0][1]

    def iface(self, name):
        return next((i for i in self.status()["interfaces"] if i["name"] == name), None)

    def addresses(self, name):
        rows = json.loads(ns("fw", "ip", "-j", "-4", "addr", "show", "dev", name).stdout or "[]")
        return sorted("%s/%s" % (a["local"], a["prefixlen"]) for r in rows for a in r.get("addr_info", []))

    def routes(self):
        return json.loads(ns("fw", "ip", "-j", "-4", "route", "show").stdout or "[]")

    def answers(self, host, port):
        """True when a TCP connection from the office PC is accepted."""
        return ns("lan", PY, "-c", PROBE, host, str(port)).returncode == 0

    def wait(self, what, check, seconds=30):
        seconds *= SLOW
        deadline = time.time() + seconds
        while time.time() < deadline:
            if check():
                return
            time.sleep(0.5)
        self.fail("%s (after %d s)\nstatus: %s\ndaemon log tail: %s"
                  % (what, seconds, json.dumps(self.status())[:1500], read(os.path.join(self.dir, "daemon.log"))[-800:]))

    @staticmethod
    def port(name, **settings):
        entry = {"name": name, "type": "ethernet", "mode": "static"}
        entry.update(settings)
        return entry

    def set_ports(self, *ports, routes=None, zones=None):
        def change(cfg):
            cfg["network"]["interfaces"] = list(ports)
            if routes is not None:
                cfg["network"]["routes"] = routes
            for zone, members in (zones or {}).items():
                next(z for z in cfg["zones"] if z["name"] == zone)["interfaces"] = members
        return change

    LAN = {"name": "lan0", "type": "ethernet", "mode": "static", "addresses": ["10.1.0.1/24"]}

    # -- the tests share one firewall, so they run in name order ----------------
    def test_1_take_over_a_port_and_change_it(self):
        before = self.iface("lan0")
        self.assertEqual((before["managed"], before["addresses"], before["kind"]), (False, ["10.1.0.1/24"], "ethernet"))
        self.assertEqual(self.iface("wan0")["zone"], "outside")

        self.applied(self.set_ports(self.LAN))
        self.assertEqual(self.addresses("lan0"), ["10.1.0.1/24"], "taking a port over as it is changes nothing")
        self.assertTrue(self.iface("lan0")["managed"])

        self.applied(self.set_ports(dict(self.LAN, addresses=["10.1.0.1/24", "10.11.0.1/24"], mtu=1400)))
        self.assertEqual(self.addresses("lan0"), ["10.1.0.1/24", "10.11.0.1/24"])
        self.assertIn("mtu 1400", ns("fw", "ip", "link", "show", "dev", "lan0").stdout)
        self.assertIn("sys:fit-packet-size", self.api([["GET", "/api/ruleset", None]])[0][1].get("text", ""),
                      "a small packet size makes connections agree on smaller segments")

        # Someone removes the address behind the firewall's back; it comes back.
        ns("fw", "ip", "addr", "del", "10.11.0.1/24", "dev", "lan0")
        self.wait("a removed address is put back", lambda: "10.11.0.1/24" in self.addresses("lan0"), 40)

        self.applied(self.set_ports(dict(self.LAN, mtu=1500)))
        self.assertEqual(self.addresses("lan0"), ["10.1.0.1/24"], "an address taken out of the settings is removed")

        put = self.api([["PUT", "/api/config/candidate", dict(self.config(), network={"interfaces": [
            dict(self.LAN, addresses=["10.1.0.1/24", "10.3.0.0/24"]), self.port("wan0", addresses=["10.1.0.200/24"]),
            {"name": "lan0.4095", "type": "vlan", "parent": "nope", "vlan": 4095, "mode": "none"}]})],
            ["POST", "/api/revert", {}]])[0]
        messages = " | ".join(e["message"] for e in put[1]["errors"])
        for expected in ("network or broadcast address", "overlaps the network", "between 1 and 4094",
                         "must be one of the interfaces configured"):
            self.assertIn(expected, messages)
        commit = self.apply(self.set_ports(self.LAN, self.port("eth-missing", addresses=["10.5.0.1/24"])))
        self.assertEqual(commit[0], 400, "a port that does not exist is refused")
        self.assertIn("no network port called eth-missing", commit[1]["error"])
        self.api([["POST", "/api/revert", {}]])

    def test_2_a_wrong_address_heals_itself(self):
        # The administrator mistypes the address of the very port they are
        # connected through, and applies on trial.
        self.assertTrue(self.answers("10.1.0.1", PORT))
        # The answer to this request is lost with the address, so it is sent
        # from the side while the test watches what happens.
        trial = int(8 * SLOW)
        sender = threading.Thread(target=self.apply, args=(self.set_ports(dict(self.LAN, addresses=["10.9.9.1/24"])), trial))
        sender.start()
        self.wait("the wrong address really is applied", lambda: self.addresses("lan0") == ["10.9.9.1/24"], 10)
        self.assertFalse(self.answers("10.1.0.1", PORT), "and the administrator is cut off")
        self.wait("the previous address returns by itself", lambda: self.addresses("lan0") == ["10.1.0.1/24"], 20)
        sender.join()
        self.assertTrue(self.reachable())
        live = self.api([["GET", "/api/config?which=running", None]])[0][1]
        self.assertEqual(live["network"]["interfaces"][0]["addresses"], ["10.1.0.1/24"])
        self.api([["POST", "/api/revert", {}]])

    def test_3_routes(self):
        self.assertEqual(self.connect("fw", "10.77.0.1", 80), "blocked", "no route to the far network yet")
        route = {"destination": "10.77.0.0/24", "gateway": "10.1.0.10", "description": "branch office"}
        warnings = self.applied(self.set_ports(self.LAN, routes=[
            route, {"destination": "10.88.0.0/16", "gateway": "172.31.0.1"}]))["warnings"]
        self.assertTrue(any("172.31.0.1 is not on a network" in w["message"] for w in warnings), warnings)
        self.assertEqual(self.connect("fw", "10.77.0.1", 80), "open lan 10.1.0.1")
        st = self.status()
        ours = [r for r in st["routes"] if r["ours"]]
        self.assertEqual([(r["destination"], r["gateway"], r["interface"]) for r in ours],
                         [("10.77.0.0/24", "10.1.0.10", "lan0")])
        self.assertIn("10.88.0.0/16 0", st["route_errors"], "an unreachable gateway is reported, not fatal")

        # Routes the operating system or an administrator added by hand are left alone.
        ns("fw", "ip", "route", "add", "10.66.0.0/24", "via", "10.1.0.10")
        ns("fw", "ip", "route", "del", "10.77.0.0/24")
        self.wait("a removed route is put back", lambda: self.connect("fw", "10.77.0.1", 80).startswith("open"), 40)
        self.applied(self.set_ports(self.LAN, routes=[]))
        left = [r["dst"] for r in self.routes()]
        self.assertNotIn("10.77.0.0/24", left)
        self.assertIn("10.66.0.0/24", left)

    def test_4_internet_connection_by_dhcp(self):
        isp = subprocess.Popen(
            ["ip", "netns", "exec", NS["isp"], "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--port=0",
             "--interface=e0", "--bind-interfaces", "--dhcp-range=198.51.100.100,198.51.100.110,2m",
             "--dhcp-option=option:router,198.51.100.1", "--dhcp-option=option:dns-server,198.51.100.53,198.51.100.54",
             "--dhcp-leasefile=%s" % os.path.join(self.dir, "isp.leases"), "--pid-file=%s" % os.path.join(self.dir, "isp.pid")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(isp)
        self.assertEqual(self.connect("lan", "198.51.100.1", 80), "blocked", "no internet before the connection is set up")

        # The port already has an address, as it would from the operating
        # system's own client; it must stay until the provider has answered.
        ns("fw", "ip", "addr", "add", "198.51.100.77/24", "dev", "wan0")
        wan = {"name": "wan0", "type": "ethernet", "mode": "dhcp", "default_route": True}
        self.applied(self.set_ports(self.LAN, wan))
        self.assertIn("198.51.100.77/24", self.addresses("wan0"))
        self.wait("the provider's address replaces it", lambda: len(self.addresses("wan0")) == 1
                  and self.addresses("wan0") != ["198.51.100.77/24"])
        address = self.addresses("wan0")[0]
        self.assertTrue(address.startswith("198.51.100.1") and address.endswith("/24"), address)
        default = [r for r in self.routes() if r["dst"] == "default"]
        self.assertEqual([(r["gateway"], r["dev"]) for r in default], [("198.51.100.1", "wan0")])
        self.assertEqual(self.connect("lan", "198.51.100.1", 80), "open isp " + address.split("/")[0],
                         "the office reaches the internet, hidden behind the provider's address")
        lease = self.iface("wan0")["lease"]
        self.assertEqual((lease["ip"], lease["router"], lease["dns"]),
                         (address.split("/")[0], "198.51.100.1", ["198.51.100.53", "198.51.100.54"]))
        self.wait("the provider's DNS servers are used by the firewall itself",
                  lambda: "nameserver 198.51.100.53" in read(self.resolv), 10)
        self.assertEqual(self.status()["dns"], ["198.51.100.53", "198.51.100.54"])

        # Restarting the manager (a software update does this) must not drop
        # the address: every connection through the firewall would die.
        self.stop()
        self.assertEqual(self.addresses("wan0"), [address], "the address stays while the manager is down")
        self.assertEqual(ns("fw", "pgrep", "-f", "udhcpc.*wan0").stdout.strip(), "", "its DHCP client stopped with it")
        seen = []
        self.__class__.start()
        for _ in range(12):
            seen.append(self.addresses("wan0"))
            time.sleep(0.5)
        self.assertEqual([s for s in seen if s != [address]], [], "and never disappears while it starts again")
        self.assertNotEqual(ns("fw", "pgrep", "-f", "udhcpc.*wan0").stdout.strip(), "")
        self.assertEqual(self.connect("lan", "198.51.100.1", 80), "open isp " + address.split("/")[0])

        # The provider goes away for good: the address is dropped when the lease runs out, not before.
        isp.terminate()
        isp.wait(timeout=5)
        self.assertEqual(self.addresses("wan0"), [address])

        # Change to a fixed address from the provider.
        static = self.port("wan0", addresses=["198.51.100.2/24"], gateway="198.51.100.1")
        self.applied(self.set_ports(self.LAN, static))
        self.assertEqual(self.addresses("wan0"), ["198.51.100.2/24"])
        self.assertEqual(ns("fw", "pgrep", "-f", "udhcpc.*wan0").stdout.strip(), "")
        default = [r for r in self.routes() if r["dst"] == "default"]
        self.assertEqual([(r["gateway"], r["dev"]) for r in default], [("198.51.100.1", "wan0")])
        self.assertEqual(self.connect("lan", "198.51.100.1", 80), "open isp 198.51.100.2")
        self.wait("the firewall falls back to the configured DNS servers",
                  lambda: "nameserver 198.51.100.99" in read(self.resolv), 10)

    @unittest.skipUnless(vlan_support(), "this kernel has no VLAN support")
    def test_5_vlan(self):
        vlan = {"name": "lan0.20", "type": "vlan", "parent": "lan0", "vlan": 20, "mode": "static", "addresses": ["10.20.0.1/24"]}
        static = self.port("wan0", addresses=["198.51.100.2/24"], gateway="198.51.100.1")
        warnings = self.applied(self.set_ports(self.LAN, static, vlan))["warnings"]
        self.assertTrue(any("not in a zone" in w["message"] for w in warnings), warnings)
        self.applied(self.set_ports(self.LAN, static, vlan, zones={"guests": ["lan0.20"]}))
        self.assertEqual(self.addresses("lan0.20"), ["10.20.0.1/24"])
        self.assertEqual(self.iface("lan0.20")["kind"], "vlan")

        # A guest device on VLAN 20 of the same cable.
        ns("lan", "ip", "link", "add", "link", "c0", "name", "c0.20", "type", "vlan", "id", "20")
        ns("lan", "ip", "addr", "add", "10.20.0.10/24", "dev", "c0.20")
        ns("lan", "ip", "link", "set", "c0.20", "up")
        ns("lan", "ip", "rule", "add", "from", "10.20.0.10", "table", "20")
        ns("lan", "ip", "route", "add", "default", "via", "10.20.0.1", "table", "20")
        self.assertEqual(self.connect("lan", "198.51.100.1", 80, "10.20.0.10"), "open isp 198.51.100.2",
                         "tagged traffic passes under the guest zone's rule")
        self.assertEqual(self.connect("lan", "198.51.100.1", 22, "10.20.0.10"), "blocked", "guests get only what their zone allows")
        self.assertEqual(self.connect("lan", "198.51.100.1", 22), "open isp 198.51.100.2", "the office keeps its own rule")

        # Renumbering the VLAN rebuilds it.
        moved = dict(vlan, vlan=21)
        self.applied(self.set_ports(self.LAN, static, moved))
        self.assertIn("id 21", ns("fw", "ip", "-d", "link", "show", "dev", "lan0.20").stdout)
        self.assertEqual(self.connect("lan", "198.51.100.1", 80, "10.20.0.10"), "blocked")
        self.applied(self.set_ports(self.LAN, static, zones={"guests": []}))
        self.assertNotEqual(ns("fw", "ip", "link", "show", "dev", "lan0.20").returncode, 0, "a deleted VLAN is removed")
        ns("lan", "ip", "link", "del", "c0.20")

    @unittest.skipUnless(pppoe_support(), "needs kernel PPPoE, ppp, pppoe and ZG_TEST_PPPOE=1")
    def test_6_pppoe(self):
        secrets = "/etc/ppp/chap-secrets"
        original = read(secrets) if os.path.exists(secrets) else None
        options = os.path.join(self.dir, "pppoe-server-options")
        with open(options, "w") as fh:
            fh.write("require-chap\nms-dns 100.64.0.53\nlcp-echo-interval 5\nlcp-echo-failure 3\nnodefaultroute\n")
        with open(secrets, "a") as fh:
            fh.write(TEST_ACCOUNT)
        server = subprocess.Popen(["ip", "netns", "exec", NS["isp"], "pppoe-server", "-F", "-I", "e0", "-L", "100.64.0.1",
                                   "-R", "100.64.0.10", "-N", "4", "-O", options],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(server)
        try:
            port = {"name": "wan0", "type": "ethernet", "mode": "none"}
            line = {"name": "internet", "type": "pppoe", "parent": "wan0", "username": "zgtest"}
            commit = self.apply(self.set_ports(self.LAN, port, line, zones={"outside": ["internet"]}))
            self.assertEqual(commit[0], 400, commit)
            self.assertIn("no password yet", commit[1]["error"])
            saved = self.api([["POST", "/api/network/password", {"name": "internet", "password": "zgsecret"}]])[0]
            self.assertEqual(saved[0], 200, saved)
            self.assertNotIn("zgsecret", json.dumps(self.config()), "the password is not part of the configuration")
            self.applied(self.set_ports(self.LAN, port, line, zones={"outside": ["internet"]}))
            self.wait("the PPPoE connection comes up", lambda: (self.iface("internet") or {}).get("lease"), 60)
            self.assertEqual(self.addresses("internet"), ["100.64.0.10/32"])
            self.assertEqual(self.addresses("wan0"), [], "the port underneath carries no address of its own")
            default = [r for r in self.routes() if r["dst"] == "default"]
            self.assertEqual([r["dev"] for r in default], ["internet"])
            self.assertEqual(self.connect("lan", "100.64.0.1", 80), "open isp 100.64.0.10")
            self.wait("the provider's DNS server is used", lambda: "nameserver 100.64.0.53" in read(self.resolv), 10)
            self.assertIn("sys:fit-packet-size", self.api([["GET", "/api/ruleset", None]])[0][1].get("text", ""))
            self.assertIn("mtu 1492", ns("fw", "ip", "link", "show", "dev", "internet").stdout)

            # The provider drops the session; the firewall dials again by itself.
            sh("pkill", "-f", "pppd pty", check=False)
            self.wait("the connection is seen to drop", lambda: not (self.iface("internet") or {}).get("lease"), 40)
            self.wait("and comes back", lambda: (self.iface("internet") or {}).get("lease"), 60)
            # The provider may hand out a different address this time.
            again = self.iface("internet")["lease"]["ip"]
            self.assertEqual(self.addresses("internet"), [again + "/32"])
            self.assertEqual(self.connect("lan", "100.64.0.1", 80), "open isp " + again)

            # A wrong user name is explained, not just "down".
            self.applied(self.set_ports(self.LAN, port, dict(line, username="nobody"), zones={"outside": ["internet"]}))
            self.wait("a refused login is reported",
                      lambda: "refused the user name or password" in ((self.iface("internet") or {}).get("error") or ""), 60)
            self.applied(self.set_ports(self.LAN, port, line, zones={"outside": ["internet"]}))
            self.wait("the corrected login connects", lambda: (self.iface("internet") or {}).get("lease"), 60)

            self.applied(self.set_ports(self.LAN, self.port("wan0", addresses=["198.51.100.2/24"], gateway="198.51.100.1"),
                                        zones={"outside": ["wan0"]}))
            self.wait("deleting the connection hangs up", lambda: ns("fw", "ip", "link", "show", "dev", "internet").returncode != 0, 20)
        finally:
            server.terminate()
            sh("pkill", "-f", "pppd pty", check=False)
            if original is None:
                os.remove(secrets)
            else:
                with open(secrets, "w") as fh:
                    fh.write(original)

    def test_7_hand_everything_back(self):
        self.applied(self.set_ports(self.LAN, self.port("wan0", addresses=["198.51.100.2/24"], gateway="198.51.100.1"),
                                    routes=[{"destination": "10.77.0.0/24", "gateway": "10.1.0.10"}]))
        self.applied(self.set_ports(routes=[]))
        self.assertEqual(self.addresses("lan0"), ["10.1.0.1/24"], "addresses stay when a port is handed back")
        self.assertEqual(self.addresses("wan0"), ["198.51.100.2/24"])
        self.assertEqual([r for r in self.status()["routes"] if r["ours"]], [], "but the firewall's own routes go")
        self.assertFalse(self.iface("lan0")["managed"])
        self.assertTrue(self.reachable())


if __name__ == "__main__":
    unittest.main()
