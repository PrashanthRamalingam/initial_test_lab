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
    source = (sys.argv[3], 0) if len(sys.argv) > 3 else None
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.5, source_address=source)
    print("open", s.recv(100).decode())
except ConnectionRefusedError:
    print("refused %.2f" % (time.time() - start))
except OSError:
    print("blocked")
"""

API = r"""
import json, os, sys, urllib.request, urllib.error, http.cookiejar
base, steps = sys.argv[1], json.loads(sys.argv[2])
patience = 3 * float(os.environ.get("ZG_TEST_SLOW", "1"))  # raise ZG_TEST_SLOW on a slow machine
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
csrf, out = "", []
for method, path, body in steps:
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None)
    req.add_header("X-ZG-CSRF", csrf)
    try:
        with opener.open(req, timeout=patience) as res: data = json.loads(res.read() or b"{}"); code = res.status
    except urllib.error.HTTPError as e: data = json.loads(e.read() or b"{}"); code = e.code
    except OSError as e: data = {"error": str(e)}; code = 0
    if path == "/api/login" and code == 200: csrf = data["csrf"]
    out.append([code, data])
print(json.dumps(out))
"""


BURST = r"""
import socket, sys, threading
host, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
opened = []
def one():
    try:
        s = socket.create_connection((host, port), timeout=1.0); s.recv(100); s.close(); opened.append(1)
    except OSError:
        pass
threads = [threading.Thread(target=one) for _ in range(count)]
for t in threads: t.start()
for t in threads: t.join()
print(len(opened))
"""

FAKE_DNS = r"""
# An "internet" DNS server: names under video.example live at one address, everything else at another.
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("203.0.113.50", 53))
while True:
    data, peer = s.recvfrom(512)
    i, labels = 12, []
    while data[i]:
        labels.append(data[i + 1:i + 1 + data[i]].decode()); i += 1 + data[i]
    question = data[12:i + 5]
    qtype = struct.unpack("!H", data[i + 1:i + 3])[0]
    name = ".".join(labels).lower()
    address = sys.argv[1] if name == "video.example" or name.endswith(".video.example") else sys.argv[2]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(address) if qtype == 1 else b""
    s.sendto(data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if answer else 0, 0, 0) + question + answer, peer)
"""

PORTAL = r"""
import json, sys, urllib.request, urllib.error
base, path, body = sys.argv[1], sys.argv[2], sys.argv[3]
req = urllib.request.Request(base + path, method="POST" if body != "-" else "GET", data=body.encode() if body != "-" else None)
req.add_header("X-ZG-Portal", "1")
try:
    with urllib.request.urlopen(req, timeout=3) as res: print(json.dumps([res.status, json.loads(res.read())]))
except urllib.error.HTTPError as e: print(json.dumps([e.code, json.loads(e.read() or b"{}")]))
except OSError as e: print(json.dumps([0, {"error": str(e)}]))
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


REPLY = r"""
# A server that answers only after it has been sent something, so a client
# can tell whether its request arrived.  "PING n" lines get "PONG n" back.
import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1]))); s.listen(32)
def handle(c):
    try:
        c.settimeout(30)
        while True:
            data = c.recv(65536)
            if not data: break
            if data.startswith(b"PING"): c.sendall(data.replace(b"PING", b"PONG")); continue
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"); break
    except OSError: pass
    finally: c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
"""

WEB = r"""
# Fetch a page: host port path [Host header] [text in the body]
import socket, sys
host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
name = sys.argv[4] if len(sys.argv) > 4 else host
body = sys.argv[5] if len(sys.argv) > 5 else ""
try:
    s = socket.create_connection((host, port), timeout=2); s.settimeout(3)
    s.sendall(("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s" % (path, name, len(body), body)).encode())
    print(s.recv(100).decode().split("\r\n")[0].split(" ")[1])
except ConnectionResetError: print("reset")
except OSError: print("blocked")
"""

TLS = r"""
# Start a TLS connection naming a site, against a server that does not speak
# TLS: "reached" means the greeting got through and the server answered.
import socket, ssl, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2); s.settimeout(3)
    ssl.create_default_context().wrap_socket(s, server_hostname=sys.argv[3])
    print("reached")
except ssl.SSLError: print("reached")
except ConnectionResetError: print("reset")
except OSError: print("blocked")
"""

LONG = r"""
# One connection kept open: say something, wait, say something again.
import socket, sys, time
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2); s.settimeout(4)
    s.sendall(b"PING 1\n"); first = s.recv(100)
    time.sleep(float(sys.argv[3]))
    s.sendall(b"PING 2\n"); print("survived" if s.recv(100) == b"PONG 2\n" and first == b"PONG 1\n" else "broken")
except OSError as e: print("broken", type(e).__name__)
"""


def model_days():
    return ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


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
        # On a kernel whose nftables cannot queue packets, the inspection test
        # hands traffic to the engine with an iptables rule of its own.
        probe = "table inet zgt_probe {\n chain c { type filter hook forward priority 10;\n queue to 80\n }\n}\n"
        cls.kernel_queue = subprocess.run(["nft", "-c", "-f", "-"], input=probe, capture_output=True,
                                          text=True).returncode == 0
        cls.procs.append(subprocess.Popen(
            ["ip", "netns", "exec", NS["fw"], PY, "-m", "zonegate", "--data", cls.dir, "run",
             "--listen", "0.0.0.0:%d" % PORT, "--insecure-http"]
            + ([] if cls.kernel_queue else ["--inspect-hook", "external"]),
            cwd=ROOT, stdout=cls.log, stderr=subprocess.STDOUT))
        deadline = time.time() + 15 * float(os.environ.get("ZG_TEST_SLOW", "1"))
        while time.time() < deadline:
            with open(os.path.join(cls.dir, "daemon.log")) as fh:
                text = fh.read()
            if "password:" in text:
                cls.password = text.split("password:")[1].split()[0]
                break
            time.sleep(0.2)
        else:
            cls.tearDownClass()  # leave nothing running behind a failed start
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

    def apply(self, cfg, comment=""):
        put, commit = self.api("in", "10.1.0.1", [["PUT", "/api/config/candidate", cfg],
                                                   ["POST", "/api/commit", {"comment": comment}]])
        self.assertEqual((put[0], put[1].get("errors"), commit[0]), (200, [], 200), (put, commit))
        return put[1]["warnings"]

    def counters(self):
        return self.api("in", "10.1.0.1", [["GET", "/api/counters", None]])[0][1]["counters"]

    def test_86_spoofed_sources_and_floods(self):
        # A host on the internet side pretends to be an office address.
        ns("out", "ip", "addr", "add", "10.1.0.99/32", "dev", "s0")
        before = self.counters().get("sys:anti-spoof", {"packets": 0})["packets"]
        self.assertEqual(self.connect("out", "203.0.113.1", 8080), "open dmz 203.0.113.50", "an honest source is served")
        self.assertEqual(ns("out", PY, "-c", CLIENT, "203.0.113.1", "8080", "10.1.0.99").stdout.strip(), "blocked")
        self.assertGreater(self.counters()["sys:anti-spoof"]["packets"], before,
                           "the forged packets were dropped by the reverse-path check")
        ns("out", "ip", "addr", "del", "10.1.0.99/32", "dev", "s0")
        logs = self.api("in", "10.1.0.1", [["GET", "/api/logs?q=anti-spoof", None]])[0][1]["records"]
        self.assertIn("10.1.0.99", {r["src"] for r in logs})

        # Flood protection: one outside address may open only a few new connections per second.
        cfg = config()
        cfg["system"]["protection"] = {"flood": {"enabled": True, "zones": ["outside"], "new_per_second": 5}}
        self.apply(cfg, "flood protection")
        burst = lambda origin, host, port: int(ns(origin, PY, "-c", BURST, host, str(port), "60").stdout.strip())
        got = burst("out", "203.0.113.1", 8080)
        self.assertTrue(5 <= got <= 30, "a burst of 60 from one outside address is cut down (got %d)" % got)
        self.assertGreater(self.counters()["sys:flood"]["packets"], 0)
        self.assertEqual(burst("in", "203.0.113.50", 80), 60, "zones without the limit are not slowed")
        time.sleep(1.5)
        self.assertEqual(self.connect("out", "203.0.113.1", 8080), "open dmz 203.0.113.50", "and the limit lifts by itself")
        self.apply(config(), "flood protection off")

    def test_87_schedules_and_expiry(self):
        now = time.localtime()
        clock = lambda shift: "%02d:%02d" % ((now.tm_hour + shift) % 24, now.tm_min)
        today = model_days()[now.tm_wday]
        other_days = [d for d in model_days() if d != today]
        day = lambda shift: time.strftime("%Y-%m-%d", time.localtime(time.time() + shift * 86400))
        cfg = config()
        cfg["schedules"] = [
            {"name": "now", "days": [today], "start": clock(-1), "end": clock(1)},
            {"name": "later", "days": [], "start": clock(2), "end": clock(3)},
            {"name": "other-days", "days": other_days, "start": clock(-1), "end": clock(1)},
        ]
        cfg["security_rules"] = [
            {"name": "ssh-in-hours", "from": ["inside"], "to": ["outside"], "service": ["tcp/22"],
             "schedule": "now", "action": "allow"},
            {"name": "alt-later", "from": ["inside"], "to": ["outside"], "service": ["tcp/2222"],
             "schedule": "later", "action": "allow"},
            {"name": "alt-other-days", "from": ["inside"], "to": ["outside"], "service": ["tcp/2222"],
             "schedule": "other-days", "action": "allow"},
            {"name": "old-exception", "from": ["dmz"], "to": ["inside"], "service": ["http"],
             "expires": day(-1), "action": "allow"},
        ] + cfg["security_rules"]
        warnings = self.apply(cfg, "schedules")
        self.assertIn("expired on %s" % day(-1), json.dumps(warnings))
        self.assertEqual(self.connect("in", "203.0.113.50", 22), "open out 203.0.113.1", "inside its schedule the rule allows")
        self.assertTrue(self.connect("in", "203.0.113.50", 2222).startswith("refused"),
                        "outside their hours or days the scheduled rules are skipped and the next rule decides")
        self.assertEqual(self.connect("dmz", "10.1.0.10", 80), "blocked", "an expired rule no longer matches")
        cfg["security_rules"][3]["expires"] = day(1)
        cfg["security_rules"][0]["schedule"] = "later"
        self.apply(cfg, "schedules swapped")
        self.assertEqual(self.connect("dmz", "10.1.0.10", 80), "open in 10.2.0.10", "a rule that has not expired works")
        self.assertEqual(self.connect("in", "203.0.113.50", 22), "blocked")
        self.apply(config(), "schedules removed")

    def test_88_applications(self):
        for extra in ("203.0.113.90", "203.0.113.91"):
            ns("out", "ip", "addr", "add", extra + "/24", "dev", "s0")
        self.procs.insert(0, subprocess.Popen(["ip", "netns", "exec", NS["out"], PY, "-c", FAKE_DNS,
                                               "203.0.113.90", "203.0.113.91"]))
        time.sleep(0.4)
        dns = lambda name: ns("in", PY, "-c", DNS, "10.1.0.1", name).stdout.strip()
        cfg = config()
        cfg["applications"] = [{"name": "video", "domains": ["video.example"]}]
        cfg["security_rules"].insert(0, {"name": "no-video", "from": ["inside"], "to": ["outside"],
                                         "applications": ["video"], "action": "reject"})
        self.apply(cfg, "application rule")
        self.assertEqual(self.connect("in", "203.0.113.90", 80), "open out 203.0.113.1",
                         "an address is not tied to the application until a device looks the name up")
        self.assertEqual(dns("www.video.example"), "A 203.0.113.90")
        self.assertEqual(dns("news.example"), "A 203.0.113.91")
        self.assertTrue(self.connect("in", "203.0.113.90", 80).startswith("refused"),
                        "after the lookup the application's address is matched by the rule")
        self.assertEqual(self.connect("in", "203.0.113.91", 80), "open out 203.0.113.1", "other sites are untouched")
        cfg["system"]["hostname"] = "testfw2"
        self.apply(cfg, "unrelated change")
        self.assertTrue(self.connect("in", "203.0.113.90", 80).startswith("refused"),
                        "learned addresses survive a reload of the rules")
        seen = {(r["rule"], r["dst"]) for r in
                self.api("in", "10.1.0.1", [["GET", "/api/logs?limit=50", None]])[0][1]["records"]}
        self.assertIn(("no-video", "203.0.113.90"), seen)

        # The other way to stop an application: refuse to resolve its names at all.
        cfg = config()
        cfg["applications"] = [{"name": "video", "domains": ["video.example"]}]
        cfg["dns"]["filter"]["block_apps"] = ["video"]
        self.apply(cfg, "application blocked by name")
        self.assertEqual(dns("cdn.video.example"), "A 0.0.0.0")
        self.assertEqual(dns("news.example"), "A 203.0.113.91")
        # Nothing is connected to, so the traffic log learns of the block from the DNS service.
        time.sleep(1.5)
        blocked = [r for r in self.api("in", "10.1.0.1", [["GET", "/api/logs?limit=50&q=app-block", None]])[0][1]["records"]]
        self.assertEqual([(r["rule"], r["action"], r["src"], r["dst"]) for r in blocked],
                         [("app-block:video", "deny", "10.1.0.10", "cdn.video.example")])
        self.apply(config(), "applications removed")

    def test_89_users_and_sign_in(self):
        ns("in", "ip", "addr", "add", "10.1.0.20/24", "dev", "c0")
        portal = lambda origin, host, path, body="-": json.loads(
            ns(origin, PY, "-c", PORTAL, "http://%s:8444" % host, path, body if body == "-" else json.dumps(body)).stdout)
        cfg = config()
        cfg["users"] = [{"name": "asha", "groups": ["staff"]}, {"name": "printer", "addresses": ["10.1.0.20"]}]
        cfg["identity"] = {"portal": {"enabled": True, "zones": ["inside"], "hours": 1}}
        cfg["security_rules"].insert(0, {"name": "staff-ssh", "from": ["inside"], "to": ["outside"],
                                         "users": ["staff"], "service": ["tcp/22"], "action": "allow"})
        cfg["security_rules"].insert(1, {"name": "printer-alt", "from": ["inside"], "to": ["outside"],
                                         "users": ["printer"], "service": ["tcp/2222"], "action": "allow"})
        self.apply(cfg, "users")
        ssh = lambda source=None: ns("in", PY, "-c", CLIENT, "203.0.113.50", "22", *([source] if source else [])).stdout.strip()
        self.assertEqual(ssh(), "blocked", "nobody is signed in yet")
        self.assertEqual(ns("in", PY, "-c", CLIENT, "203.0.113.50", "2222", "10.1.0.20").stdout.strip(),
                         "open out 203.0.113.1", "a user with a fixed address needs no sign-in")
        self.assertTrue(self.connect("in", "203.0.113.50", 2222).startswith("refused"), "other devices do not get that rule")

        set_pw = self.api("in", "10.1.0.1", [["POST", "/api/users/password", {"name": "asha", "password": "correct horse 42"}],
                                             ["POST", "/api/users/password", {"name": "nobody", "password": "correct horse 42"}]])
        self.assertEqual([r[0] for r in set_pw], [200, 400])
        self.assertEqual(portal("out", "203.0.113.1", "/api/portal")[0], 0, "the sign-in page is not offered to the internet")
        self.assertEqual(portal("in", "10.1.0.1", "/api/portal")[1]["user"], "")
        self.assertEqual(portal("in", "10.1.0.1", "/api/portal/login", {"username": "asha", "password": "wrong"})[0], 401)
        self.assertEqual(ssh(), "blocked")
        ok = portal("in", "10.1.0.1", "/api/portal/login", {"username": "Asha", "password": "correct horse 42"})
        self.assertEqual((ok[0], ok[1]["user"], ok[1]["address"]), (200, "asha", "10.1.0.10"))
        self.assertEqual(ssh(), "open out 203.0.113.1", "signing in takes effect at once, through the group rule")
        self.assertEqual(ssh("10.1.0.20"), "blocked", "another device on the same network is not signed in")
        status, logs = self.api("in", "10.1.0.1", [["GET", "/api/users/status", None], ["GET", "/api/logs?q=staff-ssh", None]])
        asha = [u for u in status[1]["users"] if u["name"] == "asha"][0]
        self.assertTrue(asha["has_password"])
        self.assertEqual([s["ip"] for s in asha["signed_in"]], ["10.1.0.10"])
        self.assertEqual(logs[1]["records"][0].get("user"), "asha", "the traffic log names the user")

        cfg["system"]["hostname"] = "testfw3"
        self.apply(cfg, "unrelated change")
        self.assertEqual(ssh(), "open out 203.0.113.1", "a sign-in survives a reload of the rules")
        self.assertEqual(portal("in", "10.1.0.1", "/api/portal/logout", {})[1]["user"], "")
        self.assertEqual(ssh(), "blocked", "signing out removes the access at once")
        for _ in range(5):
            portal("in", "10.1.0.1", "/api/portal/login", {"username": "asha", "password": "guess"})
        locked = portal("in", "10.1.0.1", "/api/portal/login", {"username": "asha", "password": "correct horse 42"})
        self.assertEqual(locked[0], 401, "repeated wrong passwords lock the address out for a while")
        self.apply(config(), "users removed")
        ns("in", "ip", "addr", "del", "10.1.0.20/24", "dev", "c0")

    @unittest.skipUnless(shutil.which("suricata"), "needs the suricata package")
    def test_895_intrusion_prevention(self):
        import io
        import tarfile
        if not self.kernel_queue:
            if not shutil.which("iptables"):
                self.skipTest("this kernel cannot queue from nftables and iptables is not installed")
            last = 80 + max(1, min(4, os.cpu_count() or 1)) - 1
            target = ["--queue-balance", "80:%d" % last] if last > 80 else ["--queue-num", "80"]
            done = ns("fw", "iptables", "-t", "mangle", "-A", "FORWARD", "-j", "NFQUEUE", "--queue-bypass", *target)
            self.assertEqual(done.returncode, 0, done.stderr)

        # A tiny signature set, published the way the real one is, on this machine.
        site = os.path.join(self.dir, "signature-site")
        os.makedirs(site)
        rule = ('alert tcp any any -> any any (msg:"ET MALWARE Lab marker"; content:"%s"; '
                'classtype:trojan-activity; sid:%d; rev:1; metadata:signature_severity %s;)\n')
        files = {
            "rules/emerging-malware.rules": rule % ("ZGLABMAJOR", 2900001, "Major")
                                            + rule % ("ZGLABCRIT", 2900002, "Critical")
                                            + "#" + rule % ("ZGLABUNUSED", 2900003, "Major"),
            "rules/emerging-info.rules": rule % ("ZGLABINFO", 2900004, "Informational"),
            "rules/../../escape.rules": rule % ("X", 2900005, "Major"),
        }
        with tarfile.open(os.path.join(site, "rules.tar.gz"), "w:gz") as tar:
            for name, text in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(text)
                tar.addfile(info, io.BytesIO(text.encode()))
        self.procs.insert(0, subprocess.Popen(["ip", "netns", "exec", NS["fw"], PY, "-m", "http.server", "8099",
                                               "--bind", "127.0.0.1", "--directory", site],
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        self.procs.insert(0, subprocess.Popen(["ip", "netns", "exec", NS["out"], PY, "-c", REPLY, "8088"]))
        time.sleep(0.5)

        web = lambda path="/", host="news.example", body="": ns(
            "in", PY, "-c", WEB, "203.0.113.50", "8088", path, host, body).stdout.strip()
        status = lambda: self.api("in", "10.1.0.1", [["GET", "/api/ips", None]])[0][1]
        threats = lambda: self.api("in", "10.1.0.1", [["GET", "/api/threats?limit=200", None]])[0][1]

        def wait(what, check, seconds=60):
            deadline = time.time() + seconds * float(os.environ.get("ZG_TEST_SLOW", "1"))
            while time.time() < deadline:
                if check():
                    return
                time.sleep(1)
            self.fail("timed out waiting for %s; engine status: %s" % (what, status()))

        def base(**ips):
            cfg = config()
            cfg["security_rules"].insert(0, {"name": "lab-out", "from": ["inside"], "to": ["outside"],
                                             "service": ["tcp/8088"], "action": "allow"})
            cfg["ips"] = dict({"enabled": True, "rules_url": "http://127.0.0.1:8099/rules.tar.gz"}, **ips)
            return cfg

        self.apply(base(enabled=False), "lab port opened, inspection still off")
        self.assertEqual(web(), "200")
        self.assertEqual(status()["state"], "off")
        # A connection opened before inspection starts must not be cut when it does.
        old = subprocess.Popen(["ip", "netns", "exec", NS["in"], PY, "-c", LONG, "203.0.113.50", "8088", "14"],
                               stdout=subprocess.PIPE, text=True)
        time.sleep(1)

        # ---- watch only -------------------------------------------------------
        self.apply(base(level="monitor"), "inspection on, watching only")
        wait("the engine to start", lambda: status()["state"] == "running")
        wait("the signatures to be downloaded and loaded", lambda: status()["signatures"].get("loaded") == 2)
        got = status()
        self.assertEqual((got["signatures"]["blocking"], got["signatures"]["skipped"], got["download_error"]), (0, 1, ""))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "escape.rules")), "nothing is written outside the store")
        self.assertEqual(old.communicate(timeout=30)[0].strip(), "survived")

        def seen(sid, action):
            return any(r["sid"] == sid and r["action"] == action for r in threats()["records"])

        def until_reported(body, sid, action, expect):
            # The engine loads new signatures in the background; ask until it reports.
            deadline = time.time() + 40
            while time.time() < deadline:
                result = web(body=body)
                if seen(sid, action):
                    self.assertEqual(result, expect)
                    return
                time.sleep(1)
            self.fail("signature %d was never reported as %s; threats: %s" % (sid, action, threats()))

        until_reported("x ZGLABMAJOR x", 2900001, "detected", "200")
        record = [r for r in threats()["records"] if r["sid"] == 2900001][0]
        self.assertEqual((record["src"], record["dst"], record["dport"], record["severity"], record["signature"]),
                         ("10.1.0.10", "203.0.113.50", 8088, "Major", "ET MALWARE Lab marker"))
        self.assertEqual(web(body="x ZGLABINFO x"), "200")
        self.assertEqual(web(body="x ZGLABUNUSED x"), "200")
        self.assertEqual(web(path="/firewall-inspection-test"), "200")
        wait("the self-test to be reported", lambda: seen(9900001, "detected"), 15)
        self.assertFalse(any(r["sid"] in (2900003, 2900004) for r in threats()["records"]),
                         "unused and informational signatures are not reported")

        # ---- block what the publisher rates critical ---------------------------
        self.apply(base(level="critical"), "block critical")
        wait("the new level to be counted", lambda: status()["signatures"].get("blocking") == 1, 15)
        until_reported("x ZGLABCRIT x", 2900002, "blocked", "blocked")
        self.assertEqual(web(body="x ZGLABMAJOR x"), "200", "a major signature is still only reported at this level")
        self.assertEqual(web(path="/firewall-inspection-test"), "blocked", "the self-test follows the level")
        self.assertEqual(web(), "200", "ordinary traffic is untouched")

        # ---- block major as well, with one exception and one forced block ------
        self.apply(base(level="major", ignore=[{"sid": 2900002, "note": "false alarm in the lab"}],
                        block=[{"sid": 2900004}], informational=True), "block major, with exceptions")
        wait("the exception to be counted", lambda: status()["signatures"].get("ignored") == 1, 15)
        until_reported("x ZGLABMAJOR x", 2900001, "blocked", "blocked")
        until_reported("x ZGLABINFO x", 2900004, "blocked", "blocked")
        self.assertEqual(web(body="x ZGLABCRIT x"), "200", "an ignored signature no longer blocks")
        summary = threats()["summary"]
        self.assertGreaterEqual(summary["blocked"], 3)
        self.assertEqual(summary["sources"][0]["name"], "10.1.0.10")

        # ---- a blocked application is stopped by the name inside the traffic ----
        cfg = base(level="monitor")
        cfg["applications"] = [{"name": "video", "domains": ["video.example"]}]
        cfg["dns"]["filter"]["block_apps"] = ["video"]
        self.apply(cfg, "application blocked")
        tls = lambda name: ns("in", PY, "-c", TLS, "203.0.113.50", "8088", name).stdout.strip()
        wait("the application signatures to load", lambda: tls("www.video.example") != "reached", 40)
        self.assertEqual(tls("www.video.example"), "reset", "a device that skipped our DNS is still stopped")
        self.assertEqual(tls("video.example"), "reset")
        self.assertEqual(tls("news.example"), "reached")
        self.assertEqual(tls("notvideo.example"), "reached", "only the name and names under it match")
        self.assertEqual(web(host="cdn.video.example"), "reset")
        self.assertEqual(web(host="news.example"), "200")
        wait("the application block to be reported", lambda: any(
            r["signature"] == "Blocked application: video" and r["detail"] == "www.video.example"
            and r["action"] == "blocked" for r in threats()["records"]), 15)

        # ---- the engine stops: traffic keeps flowing, and it is started again ---
        killed = status()["pid"]
        os.kill(killed, 9)
        self.assertEqual(web(), "200", "traffic is not held up while inspection is down")
        # (Asking for "not running" first would miss a restart quicker than the question.)
        wait("the engine to be restarted", lambda: status()["state"] == "running" and status()["pid"] not in (None, killed), 75)
        self.assertIn("stopped", status()["error"])

        # ---- own signatures are checked before they are accepted ----------------
        bad = base(custom='alert tcp any any -> any any (msg:"broken"; content:"x; sid:9000009;)')
        put, commit = self.api("in", "10.1.0.1", [["PUT", "/api/config/candidate", bad],
                                                   ["POST", "/api/commit", {"comment": "bad signature"}]])
        self.assertEqual(commit[0], 400, commit)
        self.assertIn("rejected", commit[1]["error"])
        self.apply(base(level="monitor", custom='drop tcp any any -> any any (msg:"Own rule"; content:"ZGLABOWN"; '
                                                'sid:9000010; rev:1;)'), "own signature")
        until_reported("x ZGLABOWN x", 9000010, "blocked", "blocked")

        # ---- off again -----------------------------------------------------------
        self.apply(config(), "inspection off")
        wait("the engine to stop", lambda: status()["state"] == "off", 20)
        self.assertEqual(self.connect("in", "203.0.113.50", 80), "open out 203.0.113.1")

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
