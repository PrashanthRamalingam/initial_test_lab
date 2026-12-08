"""Live test: real packets through the real firewall.

Builds four isolated network stacks (network namespaces) on this machine:

    inside client 10.1.0.10 --[in0]              [out0]-- internet host 203.0.113.50
                                  ZoneGate firewall
    dmz server    10.2.0.10 --[dmz0]

then starts ZoneGate in the firewall namespace and checks, with real TCP
connections, that the policy allows, blocks, rejects and translates exactly
as configured, that the traffic log sees it, and that an unconfirmed commit
rolls itself back.

Needs Linux, root, nftables and iproute2:   sudo python3 -m unittest tests.test_integration
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

# Set ZONEGATE_ROOT to test an installed copy (e.g. /opt/zonegate) instead of this checkout.
ROOT = os.environ.get("ZONEGATE_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NS = {"in": "zgt-in", "dmz": "zgt-dmz", "out": "zgt-out", "fw": "zgt-fw"}
PORT = 8443
PY = sys.executable

SERVER = r"""
import socket, sys, threading
name, ports = sys.argv[1], [int(p) for p in sys.argv[2:]]
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(16)
    while True:
        c, peer = s.accept()
        try: c.sendall(("%s %s" % (name, peer[0])).encode())
        finally: c.close()
for p in ports: threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
"""

CLIENT = r"""
import socket, sys, time
start = time.time()
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.5)
    print("open", s.recv(100).decode())
except ConnectionRefusedError:
    print("refused %.2f" % (time.time() - start))
except OSError:
    print("blocked")
"""

API = r"""
import json, sys, urllib.request, urllib.error, http.cookiejar
base, steps = sys.argv[1], json.loads(sys.argv[2])
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
csrf, out = "", []
for method, path, body in steps:
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None)
    req.add_header("X-ZG-CSRF", csrf)
    try:
        with opener.open(req, timeout=3) as res: data = json.loads(res.read() or b"{}"); code = res.status
    except urllib.error.HTTPError as e: data = json.loads(e.read() or b"{}"); code = e.code
    except OSError as e: data = {"error": str(e)}; code = 0
    if path == "/api/login" and code == 200: csrf = data["csrf"]
    out.append([code, data])
print(json.dumps(out))
"""


DNS = r"""
import socket, struct, sys
name = sys.argv[2]
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
query += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
try:
    s.sendto(query, (sys.argv[1], 53)); data = s.recv(512)
    answers = struct.unpack("!H", data[6:8])[0]
    print("A " + socket.inet_ntoa(data[-4:]) if answers else "rcode %d" % (data[3] & 15))
except OSError:
    print("blocked")
"""

DHCP = r"""
import socket, struct, sys
mac = bytes.fromhex(sys.argv[2].replace(":", ""))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, sys.argv[1].encode())
s.bind(("0.0.0.0", 68)); s.settimeout(8)  # the server pings a pool address before offering it
def packet(kind, extra=b""):
    head = struct.pack("!BBBBIHH4s4s4s4s", 1, 1, 6, 0, 0x5A474154, 0, 0x8000, *[bytes(4)] * 4)
    return head + mac + bytes(10) + bytes(192) + bytes([99, 130, 83, 99, 53, 1, kind]) + extra + b"\xff"
def reply():
    data = s.recv(1500); opts, i, out = data[240:], 0, {}
    while i < len(opts) and opts[i] != 255:
        out[opts[i]] = opts[i + 2:i + 2 + opts[i + 1]]; i += 2 + opts[i + 1]
    return socket.inet_ntoa(data[16:20]), out
try:
    s.sendto(packet(1), ("255.255.255.255", 67)); ip, o = reply()
    s.sendto(packet(3, bytes([50, 4]) + socket.inet_aton(ip) + bytes([54, 4]) + o[54]), ("255.255.255.255", 67))
    ip2, o2 = reply()
    print(ip2, o2[53][0], socket.inet_ntoa(o2[3]), socket.inet_ntoa(o2[6]))
except OSError as e:
    print("no-reply", e)
"""


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def ns(name, *cmd, **kw):
    return subprocess.run(["ip", "netns", "exec", NS[name]] + list(cmd), capture_output=True, text=True, **kw)


def config():
    return {
        "system": {"hostname": "testfw", "mgmt": {"allow_zones": ["inside"], "allow_sources": ["any"]}},
        "zones": [
            {"name": "inside", "interfaces": ["in0"]},
            {"name": "dmz", "interfaces": ["dmz0"]},
            {"name": "outside", "interfaces": ["out0"]},
        ],
        "addresses": [{"name": "web-srv", "value": "10.2.0.10"}],
        "services": [{"name": "http", "protocol": "tcp", "ports": "80"}],
        "security_rules": [
            {"name": "web-out", "from": ["inside"], "to": ["outside"], "service": ["http"], "action": "allow"},
            {"name": "reject-2222", "from": ["inside"], "to": ["outside"], "service": ["tcp/2222"], "action": "reject"},
            {"name": "publish-web", "from": ["outside"], "to": ["dmz"], "destination": ["web-srv"],
             "service": ["http"], "action": "allow"},
            {"name": "inside-to-dmz", "from": ["inside"], "to": ["dmz"], "action": "allow"},
        ],
        "nat_rules": [
            {"name": "internet", "type": "source", "from": ["inside"], "to": ["outside"]},
            {"name": "pub-web", "type": "destination", "from": ["outside"], "destination": ["203.0.113.1"],
             "service": ["tcp/8080"], "translation": {"address": "10.2.0.10", "port": 80}},
        ],
        "dhcp": [{"interface": "in0", "start": "10.1.0.100", "end": "10.1.0.110", "lease_hours": 1,
                  "reservations": [{"name": "printer", "mac": "aa:bb:cc:00:00:01", "ip": "10.1.0.50"}]}],
        "dns": {"enabled": True, "zones": ["inside"], "upstream": ["203.0.113.50"],
                "records": [{"name": "nas.lan", "ip": "10.1.0.5"}],
                "filter": {"enabled": True, "block": ["ads.example"], "allow": ["good.ads.example"],
                           "feeds": [{"name": "testfeed", "url": "http://203.0.113.50/domains.txt"}]}},
        "blocklist": {"enabled": True, "block": ["203.0.113.66"], "allow": ["203.0.113.88"],
                      "feeds": [{"name": "testfeed", "url": "http://203.0.113.50/addresses.txt"}]},
    }


@unittest.skipUnless(
    sys.platform == "linux" and os.geteuid() == 0 and shutil.which("nft") and shutil.which("ip"),
    "needs Linux, root, nftables and iproute2",
)
class LiveFirewallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.procs = []
        cls.dir = tempfile.mkdtemp()
        cls.teardown_net()
        for name in NS.values():
            sh("ip", "netns", "add", name)
            sh("ip", "-n", name, "link", "set", "lo", "up")
        links = [("in", "c0", "in0", "10.1.0.10/24", "10.1.0.1/24"),
                 ("dmz", "d0", "dmz0", "10.2.0.10/24", "10.2.0.1/24"),
                 ("out", "s0", "out0", "203.0.113.50/24", "203.0.113.1/24")]
        for name, host_if, fw_if, host_ip, fw_ip in links:
            sh("ip", "link", "add", host_if, "netns", NS[name], "type", "veth", "peer", "name", fw_if, "netns", NS["fw"])
            sh("ip", "-n", NS[name], "addr", "add", host_ip, "dev", host_if)
            sh("ip", "-n", NS[name], "link", "set", host_if, "up")
            sh("ip", "-n", NS["fw"], "addr", "add", fw_ip, "dev", fw_if)
            sh("ip", "-n", NS["fw"], "link", "set", fw_if, "up")
            sh("ip", "-n", NS[name], "route", "add", "default", "via", fw_ip.split("/")[0])
        for extra in ("203.0.113.66", "203.0.113.77", "203.0.113.88"):  # more "internet" hosts
            sh("ip", "-n", NS["out"], "addr", "add", extra + "/24", "dev", "s0")
        with open(os.path.join(cls.dir, "running.json"), "w") as fh:
            json.dump(config(), fh)
        for name, ports in (("out", ["80", "22", "2222"]), ("dmz", ["80", "22"]), ("in", ["80"])):
            cls.procs.append(subprocess.Popen(["ip", "netns", "exec", NS[name], PY, "-c", SERVER, name] + ports))
        cls.log = open(os.path.join(cls.dir, "daemon.log"), "w")
        cls.procs.append(subprocess.Popen(
            ["ip", "netns", "exec", NS["fw"], PY, "-m", "zonegate", "--data", cls.dir, "run",
             "--listen", "0.0.0.0:%d" % PORT, "--insecure-http"],
            cwd=ROOT, stdout=cls.log, stderr=subprocess.STDOUT))
        deadline = time.time() + 15
        while time.time() < deadline:
            with open(os.path.join(cls.dir, "daemon.log")) as fh:
                text = fh.read()
            if "password:" in text:
                cls.password = text.split("password:")[1].split()[0]
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("firewall did not start:\n" + text)
        time.sleep(0.5)

    @classmethod
    def teardown_net(cls):
        for name in NS.values():
            sh("ip", "netns", "del", name, check=False)

    @classmethod
    def tearDownClass(cls):
        sh("pkill", "-f", "wireguard-go zgtwg", check=False)
        for proc in cls.procs:
            proc.terminate()
        for proc in cls.procs:
            proc.wait(timeout=5)
        cls.log.close()
        cls.teardown_net()
        shutil.rmtree(cls.dir, True)

    def connect(self, origin, host, port):
        return ns(origin, PY, "-c", CLIENT, host, str(port)).stdout.strip()

    def api(self, origin, host, steps):
        login = [["POST", "/api/login", {"username": "admin", "password": self.password}]]
        out = ns(origin, PY, "-c", API, "http://%s:%d" % (host, PORT), json.dumps(login + steps)).stdout
        return json.loads(out)[1:] if steps else json.loads(out)

    # The tests share one firewall, so they run in name order.
    def test_1_policy_enforced_on_real_traffic(self):
        self.assertEqual(self.connect("in", "203.0.113.50", 80), "open out 203.0.113.1",
                         "allowed web traffic passes and is source-NATed to the firewall address")
        self.assertEqual(self.connect("in", "203.0.113.50", 22), "blocked", "unlisted port is dropped")
        refused = self.connect("in", "203.0.113.50", 2222)
        self.assertTrue(refused.startswith("refused"), refused)
        self.assertLess(float(refused.split()[1]), 0.5, "reject answers immediately")
        self.assertEqual(self.connect("in", "10.2.0.10", 22), "open dmz 10.1.0.10", "inside may reach the dmz")
        self.assertEqual(self.connect("dmz", "10.1.0.10", 80), "blocked", "dmz may not open connections inward")
        self.assertEqual(self.connect("out", "10.1.0.10", 80), "blocked", "outside may not reach inside")
        self.assertEqual(self.connect("out", "10.2.0.10", 22), "blocked", "outside reaches only the published port")

    def test_2_destination_nat(self):
        self.assertEqual(self.connect("out", "203.0.113.1", 8080), "open dmz 203.0.113.50",
                         "public port 8080 is forwarded to the dmz web server on port 80")
        self.assertEqual(self.connect("out", "203.0.113.1", 8081), "blocked")

    def test_3_management_only_from_inside(self):
        self.assertEqual(self.api("in", "10.1.0.1", [])[0][0], 200)
        self.assertEqual(self.api("out", "203.0.113.1", [])[0][0], 0, "management is unreachable from outside")

    def test_4_counters_and_traffic_log(self):
        time.sleep(1.0)  # log records are delivered in small batches
        counters, logs = self.api("in", "10.1.0.1", [["GET", "/api/counters", None], ["GET", "/api/logs?limit=500", None]])
        self.assertGreaterEqual(counters[1]["counters"]["rule:web-out"]["packets"], 1)
        self.assertGreaterEqual(counters[1]["counters"]["sys:cross-zone-default"]["packets"], 1)
        self.assertTrue(logs[1]["active"], logs[1]["error"])
        seen = {(r["rule"], r["action"], r["src"], r["dst"], r["dport"]) for r in logs[1]["records"]}
        self.assertIn(("web-out", "allow", "10.1.0.10", "203.0.113.50", 80), seen)
        self.assertIn(("reject-2222", "reject", "10.1.0.10", "203.0.113.50", 2222), seen)
        self.assertIn(("cross-zone-default", "deny", "10.1.0.10", "203.0.113.50", 22), seen)
        self.assertIn(("publish-web", "allow", "203.0.113.50", "10.2.0.10", 80), seen)

    def test_5_unconfirmed_commit_rolls_back(self):
        cfg = config()
        cfg["security_rules"].insert(0, {"name": "ssh-out", "from": ["inside"], "to": ["outside"],
                                         "service": ["tcp/22"], "action": "allow"})
        put, commit = self.api("in", "10.1.0.1", [["PUT", "/api/config/candidate", cfg],
                                                  ["POST", "/api/commit", {"confirm_seconds": 3}]])
        self.assertEqual((put[0], put[1]["errors"], commit[0]), (200, [], 200))
        self.assertEqual(self.connect("in", "203.0.113.50", 22), "open out 203.0.113.1", "new rule is live on trial")
        time.sleep(3.5)
        self.assertEqual(self.connect("in", "203.0.113.50", 22), "blocked", "trial expired, old policy is back")

    def test_6_lockout_heals_itself(self):
        cfg = config()
        cfg["system"]["mgmt"]["allow_zones"] = ["outside"]
        self.api("in", "10.1.0.1", [["PUT", "/api/config/candidate", cfg], ["POST", "/api/commit", {"confirm_seconds": 3}]])
        self.assertEqual(self.api("in", "10.1.0.1", [])[0][0], 0, "the admin has locked themselves out")
        time.sleep(3.5)
        self.assertEqual(self.api("in", "10.1.0.1", [])[0][0], 200, "access returns without any action")

    def test_7_dhcp_and_dns(self):
        self.assertEqual(ns("in", PY, "-c", DHCP, "c0", "aa:bb:cc:00:00:01").stdout.strip(),
                         "10.1.0.50 5 10.1.0.1 10.1.0.1", "reserved client gets its fixed address, gateway and DNS")
        lease = ns("in", PY, "-c", DHCP, "c0", "aa:bb:cc:00:00:02").stdout.split()
        self.assertEqual(lease[1:], ["5", "10.1.0.1", "10.1.0.1"], lease)
        self.assertTrue(100 <= int(lease[0].split(".")[3]) <= 110, "other clients get a pool address")
        leases = self.api("in", "10.1.0.1", [["GET", "/api/dhcp/leases", None]])[0][1]["leases"]
        self.assertIn(("aa:bb:cc:00:00:01", "10.1.0.50"), {(x["mac"], x["ip"]) for x in leases})

        dns = lambda origin, server, name: ns(origin, PY, "-c", DNS, server, name).stdout.strip()
        self.assertEqual(dns("in", "10.1.0.1", "nas.lan"), "A 10.1.0.5", "local record resolves")
        self.assertEqual(dns("in", "10.1.0.1", "ads.example"), "A 0.0.0.0", "blocked domain is sinkholed")
        self.assertEqual(dns("in", "10.1.0.1", "cdn.ads.example"), "A 0.0.0.0", "and so are its subdomains")
        self.assertNotEqual(dns("in", "10.1.0.1", "good.ads.example"), "A 0.0.0.0", "allow list carves out an exception")
        self.assertEqual(dns("out", "203.0.113.1", "nas.lan"), "blocked", "DNS is not offered to the outside")
        self.assertNotEqual(dns("in", "10.1.0.1", "tracker.example"), "A 0.0.0.0")
        up = self.api("in", "10.1.0.1", [["POST", "/api/feeds/upload",
                                          {"kind": "domains", "name": "testfeed", "text": "0.0.0.0 tracker.example\n# c\n"}]])
        self.assertEqual(up[0], [200, {"entries": 1}])
        self.assertEqual(dns("in", "10.1.0.1", "tracker.example"), "A 0.0.0.0", "uploaded list takes effect without a commit")

    def test_8_ip_blocklist(self):
        self.assertEqual(self.connect("in", "203.0.113.66", 80), "blocked", "a listed address is unreachable even on an allowed port")
        self.assertEqual(self.connect("in", "203.0.113.77", 80), "open out 203.0.113.1")
        up = self.api("in", "10.1.0.1", [["POST", "/api/feeds/upload", {
            "kind": "addresses", "name": "testfeed",
            "text": "203.0.113.76/31 ; bad hosts\n203.0.113.88\n10.0.0.0/8\nnot-an-address\n"}]])
        self.assertEqual(up[0][0], 200)
        self.assertEqual(self.connect("in", "203.0.113.77", 80), "blocked", "a feed entry blocks it")
        self.assertEqual(self.connect("in", "203.0.113.88", 80), "open out 203.0.113.1", "the allow list wins over a feed")
        self.assertEqual(self.connect("in", "10.2.0.10", 22), "open dmz 10.1.0.10", "a feed can never block private networks")
        self.assertEqual(self.connect("in", "203.0.113.50", 80), "open out 203.0.113.1")
        feeds = self.api("in", "10.1.0.1", [["GET", "/api/feeds", None]])[0][1]["feeds"]
        self.assertEqual({(f["kind"], f["name"], f["entries"]) for f in feeds},
                         {("domains", "testfeed", 1), ("addresses", "testfeed", 2)})

    @unittest.skipUnless(shutil.which("wg") and shutil.which("wireguard-go"), "needs wireguard-tools and wireguard-go")
    def test_85_remote_access_vpn(self):
        cfg = config()
        cfg["zones"].append({"name": "vpn", "interfaces": ["zgtwg0"]})
        cfg["security_rules"].append({"name": "vpn-to-inside", "from": ["vpn"], "to": ["inside"],
                                      "service": ["http"], "action": "allow"})
        cfg["vpn"] = {"enabled": True, "interface": "zgtwg0", "port": 51820, "address": "10.99.0.1/24",
                      "endpoint": "203.0.113.1", "client_routes": ["10.1.0.0/24"]}
        put, user, commit, status = self.api("in", "10.1.0.1", [
            ["PUT", "/api/config/candidate", cfg], ["POST", "/api/vpn/users", {"name": "alice"}],
            ["POST", "/api/commit", {"comment": "vpn"}], ["GET", "/api/vpn/status", None]])
        self.assertEqual((put[0], put[1]["errors"], user[0], commit[0]), (200, [], 200, 200), (put, user, commit))
        profile = user[1]["profile"]
        self.assertEqual(user[1]["address"], "10.99.0.2")
        self.assertIn("Endpoint = 203.0.113.1:51820", profile)
        self.assertIn("<svg", user[1]["qr"])
        self.assertIn("PublicKey = %s" % status[1]["public_key"], profile)
        with open(os.path.join(self.dir, "running.json")) as fh:
            self.assertNotIn(profile.split("PrivateKey = ")[1].split()[0], json.dumps(put) + fh.read(),
                             "the user's private key is never stored")

        # The "remote worker" is the internet host: bring up its side of the tunnel.
        key_file = os.path.join(self.dir, "client.key")
        with open(key_file, "w") as fh:
            fh.write(profile.split("PrivateKey = ")[1].split()[0])
        ns("out", "wireguard-go", "zgtwgc0", timeout=30)
        for cmd in (["wg", "set", "zgtwgc0", "private-key", key_file, "peer", status[1]["public_key"],
                     "endpoint", "203.0.113.1:51820", "allowed-ips", "10.1.0.0/24", "persistent-keepalive", "5"],
                    ["ip", "addr", "add", "10.99.0.2/32", "dev", "zgtwgc0"],
                    ["ip", "link", "set", "zgtwgc0", "up"],
                    ["ip", "route", "add", "10.1.0.0/24", "dev", "zgtwgc0"]):
            done = ns("out", *cmd)
            self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.connect("out", "10.1.0.10", 80), "open in 10.99.0.2",
                         "the remote user reaches the inside server through the encrypted tunnel")
        live = self.api("in", "10.1.0.1", [["GET", "/api/vpn/status", None]])[0][1]["users"][0]
        self.assertEqual(live["name"], "alice")
        self.assertGreater(live["handshake"], 0)
        self.assertGreater(live["rx"], 0)

        # Disabling the user cuts them off.
        current = self.api("in", "10.1.0.1", [["GET", "/api/config", None]])[0][1]
        current["vpn"]["peers"][0]["enabled"] = False
        self.api("in", "10.1.0.1", [["PUT", "/api/config/candidate", current], ["POST", "/api/commit", {}]])
        self.assertEqual(self.connect("out", "10.1.0.10", 80), "blocked", "a disabled user can no longer get in")
        ns("out", "ip", "link", "del", "zgtwgc0")

    def test_9_confirmed_commit_survives_restart(self):
        cfg = config()
        cfg["security_rules"].insert(0, {"name": "ssh-out", "from": ["inside"], "to": ["outside"],
                                         "service": ["tcp/22"], "action": "allow"})
        results = self.api("in", "10.1.0.1", [["PUT", "/api/config/candidate", cfg],
                                              ["POST", "/api/commit", {"confirm_seconds": 3, "comment": "allow ssh"}],
                                              ["POST", "/api/commit/confirm", {}],
                                              ["GET", "/api/versions", None]])
        self.assertEqual([r[0] for r in results], [200, 200, 200, 200])
        self.assertEqual(results[3][1]["versions"][0]["comment"], "allow ssh")
        time.sleep(3.5)
        self.assertEqual(self.connect("in", "203.0.113.50", 22), "open out 203.0.113.1", "confirmed rule stays")
        with open(os.path.join(self.dir, "running.json")) as fh:
            self.assertEqual(json.load(fh)["security_rules"][0]["name"], "ssh-out")
        # Stopping the manager must not open or close the firewall: rules stay loaded.
        daemon = self.procs[-1]
        daemon.terminate()
        daemon.wait(timeout=5)
        self.assertEqual(self.connect("in", "203.0.113.50", 22), "open out 203.0.113.1")
        self.assertEqual(self.connect("out", "10.1.0.10", 80), "blocked")


if __name__ == "__main__":
    unittest.main()
