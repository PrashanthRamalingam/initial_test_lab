"""Software update tests.

UpdateUnitTests needs nothing but Python.  LiveUpdateTests installs a copy of
the program in a temporary folder, runs it for real (as root, in its own
network namespace so the host's firewall is untouched), publishes signed
releases on a local web server and checks that the running firewall

  * installs a correctly signed newer version and restarts into it,
  * refuses a package that was altered or signed with another key, and
  * goes back to the previous version when an update will not start.

    sudo python3 -m unittest tests.test_update
"""

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from zonegate import __version__, ed25519, updater  # noqa: E402
from zonegate.updater import UpdateError, Updater  # noqa: E402

spec = importlib.util.spec_from_file_location("release_tool", os.path.join(ROOT, "tools", "release.py"))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

SEED = bytes(range(32))
PUBLIC = ed25519.public_key(SEED).hex()
OTHER_SEED = bytes(range(1, 33))
URL = "https://updates.example/fw/latest.json"


def copy_package(target, version=None, url=URL, breakage=""):
    """Copy the program into target/zonegate with test update settings."""
    package = os.path.join(target, "zonegate")
    shutil.copytree(os.path.join(ROOT, "zonegate"), package, ignore=shutil.ignore_patterns("__pycache__"))
    with open(os.path.join(package, "vendor.json"), "w") as fh:
        json.dump({"product": "ZoneGate", "update_url": url, "update_keys": [PUBLIC]}, fh)
    if version:
        with open(os.path.join(package, "__init__.py"), "w") as fh:
            fh.write('__version__ = "%s"\n' % version)
    if breakage:
        path = os.path.join(package, "__main__.py")
        with open(path) as fh:
            text = fh.read()
        with open(path, "w") as fh:
            fh.write(text.replace("def cmd_run(args):\n", "def cmd_run(args):\n    %s\n" % breakage, 1))
    return package


def publish(workdir, out, version, seed=SEED, url=URL, breakage=""):
    src = tempfile.mkdtemp(dir=workdir)
    package = copy_package(src, version, url, breakage)
    if seed != SEED:  # sign with a key the firewall does not trust
        with open(os.path.join(package, "vendor.json"), "w") as fh:
            json.dump({"product": "ZoneGate", "update_url": url, "update_keys": [ed25519.public_key(seed).hex()]}, fh)
    for name in os.listdir(out) if os.path.isdir(out) else []:
        os.remove(os.path.join(out, name))
    release.build_release(package, seed, out, "Test release %s" % version)


class UpdateUnitTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.app = os.path.join(self.dir, "app")
        self.data = os.path.join(self.dir, "data")
        self.www = os.path.join(self.dir, "www")
        os.makedirs(self.app)
        os.makedirs(self.data)
        copy_package(self.app)
        self.settings = {"product": "ZoneGate", "update_url": URL, "update_keys": [PUBLIC]}

    def tearDown(self):
        shutil.rmtree(self.dir, True)

    def fetch(self, url, limit):
        self.assertTrue(url.startswith("https://updates.example/fw/"))
        try:
            with open(os.path.join(self.www, url.rsplit("/", 1)[1]), "rb") as fh:
                return fh.read()
        except OSError:
            raise UpdateError("could not download")

    def updater(self, **kw):
        return Updater(self.app, self.data, self.settings, fetch=self.fetch, **kw)

    def installed_version(self):
        with open(os.path.join(self.app, "zonegate", "__init__.py")) as fh:
            return fh.read()

    def test_version_order(self):
        self.assertGreater(updater.version_tuple("0.10"), updater.version_tuple("0.9.9"))
        self.assertEqual(updater.version_tuple("1.2"), (1, 2, 0, 0))
        for bad in ("", "1", "1.x", "1.2.3.4.5", "../1.2"):
            with self.assertRaises(UpdateError):
                updater.version_tuple(bad)

    def test_only_https_sources(self):
        for url in ("http://updates.example/latest.json", "ftp://updates.example/x", "file:///etc/passwd"):
            with self.assertRaises(UpdateError):
                updater.http_fetch(url, 100)

    def test_installs_a_signed_newer_version(self):
        publish(self.dir, self.www, "9.0.0")
        up = self.updater()
        state = up.check()
        self.assertEqual(state["available"]["version"], "9.0.0")
        self.assertEqual(state["available"]["notes"], "Test release 9.0.0")
        self.assertEqual(up.install()["installed"], "9.0.0")
        self.assertIn('"9.0.0"', self.installed_version())
        self.assertTrue(os.path.isdir(os.path.join(self.app, "zonegate.prev")))
        self.assertFalse(os.path.exists(os.path.join(self.app, "zonegate.new")))
        self.assertTrue(os.path.exists(os.path.join(self.data, "update-pending")))
        # The new process confirms it came up.
        fresh = Updater(self.app, self.data, self.settings, fetch=self.fetch, current="9.0.0")
        fresh.started_ok()
        self.assertFalse(os.path.exists(os.path.join(self.data, "update-pending")))
        self.assertEqual([h["event"] for h in fresh.state()["history"]], ["running", "installed"])
        self.assertIsNone(fresh.check()["available"])

    def refused(self, text):
        up = self.updater()
        with self.assertRaises(UpdateError) as caught:
            up.install()
        self.assertIn(text, str(caught.exception))
        self.assertNotIn("9.", self.installed_version())
        self.assertFalse(os.path.exists(os.path.join(self.data, "update-pending")))
        self.assertEqual(up.state()["history"][0]["event"], "failed")

    def test_refuses_altered_manifest(self):
        publish(self.dir, self.www, "9.0.0")
        path = os.path.join(self.www, "latest.json")
        with open(path) as fh:
            text = fh.read()
        with open(path, "w") as fh:
            fh.write(text.replace("9.0.0", "9.0.1"))
        self.refused("not signed by the vendor")

    def test_refuses_another_signer(self):
        publish(self.dir, self.www, "9.0.0", seed=OTHER_SEED)
        self.refused("not signed by the vendor")

    def test_refuses_altered_package(self):
        publish(self.dir, self.www, "9.0.0")
        name = [n for n in os.listdir(self.www) if n.endswith(".tar.gz")][0]
        with open(os.path.join(self.www, name), "r+b") as fh:
            fh.seek(200)
            byte = fh.read(1)
            fh.seek(200)
            fh.write(bytes([byte[0] ^ 1]))
        self.refused("does not match its signed description")

    def test_refuses_older_and_same_version(self):
        publish(self.dir, self.www, "0.1.0")
        self.assertIsNone(self.updater().check()["available"])
        self.refused("already installed")
        publish(self.dir, self.www, __version__)
        self.refused("already installed")

    def test_refuses_other_product(self):
        publish(self.dir, self.www, "9.0.0")
        self.settings["product"] = "SomethingElse"
        self.refused("different product")

    def test_refuses_version_that_fails_its_self_test(self):
        src = tempfile.mkdtemp(dir=self.dir)
        package = copy_package(src, "9.0.0")
        os.remove(os.path.join(package, "compiler.py"))
        release.build_release(package, SEED, self.www)
        self.refused("failed its self-test")

    def signed_archive(self, members):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as tar:
            for info, data in members:
                tar.addfile(info, io.BytesIO(data) if data is not None else None)
        package = raw.getvalue()
        manifest = json.dumps({"product": "ZoneGate", "version": "9.0.0", "file": "p.tar.gz",
                               "sha256": hashlib.sha256(package).hexdigest(), "size": len(package)}).encode()
        os.makedirs(self.www, exist_ok=True)
        for name, data in (("p.tar.gz", package), ("latest.json", manifest),
                           ("latest.json.sig", ed25519.sign(SEED, manifest).hex().encode())):
            with open(os.path.join(self.www, name), "wb") as fh:
                fh.write(data)

    def test_refuses_archives_that_escape_or_link(self):
        def entry(name, data=b"x", kind=None, link=""):
            info = tarfile.TarInfo(name)
            info.size = len(data) if kind is None else 0
            if kind:
                info.type, info.linkname = kind, link
            return info, (data if kind is None else None)

        for members in (
            [entry("zonegate/__main__.py"), entry("../outside.py")],
            [entry("zonegate/__main__.py"), entry("/etc/cron.d/x")],
            [entry("zonegate/__main__.py"), entry("zonegate/../../x")],
            [entry("zonegate/__main__.py"), entry("other/file.py")],
            [entry("zonegate/__main__.py"), entry("zonegate/link", kind=tarfile.SYMTYPE, link="/etc/passwd")],
            [entry("zonegate/__main__.py"), entry("zonegate/hard", kind=tarfile.LNKTYPE, link="zonegate/__main__.py")],
        ):
            self.signed_archive(members)
            self.refused("not allowed")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "outside.py")))

    def test_not_configured(self):
        self.settings["update_keys"] = []
        up = self.updater()
        self.assertFalse(up.state()["configured"])
        with self.assertRaises(UpdateError):
            up.check()

    def test_release_tool_rejects_untrusted_key(self):
        src = tempfile.mkdtemp(dir=self.dir)
        package = copy_package(src, "9.0.0")
        with self.assertRaises(SystemExit):
            release.build_release(package, OTHER_SEED, self.www)


API = r"""
import json, sys, urllib.request, urllib.error, http.cookiejar
base, steps = sys.argv[1], json.loads(sys.argv[2])
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
csrf, out = "", []
for method, path, body in steps:
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None)
    req.add_header("X-ZG-CSRF", csrf)
    try:
        with opener.open(req, timeout=120) as res: data = json.loads(res.read() or b"{}"); code = res.status
    except urllib.error.HTTPError as e: data = json.loads(e.read() or b"{}"); code = e.code
    except OSError as e: data = {"error": str(e)}; code = 0
    if path == "/api/login" and code == 200: csrf = data["csrf"]
    out.append([code, data])
print(json.dumps(out))
"""

NETNS = "zgt-upd"
LIVE_URL = "http://127.0.0.1:18080/latest.json"
BASE = "http://127.0.0.1:18443"


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0 and shutil.which("nft")
                     and shutil.which("ip"), "needs Linux, root, nftables and iproute2")
class LiveUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.app, cls.data, cls.www = (os.path.join(cls.dir, n) for n in ("app", "data", "www"))
        os.makedirs(cls.app)
        os.makedirs(cls.www)
        copy_package(cls.app, url=LIVE_URL)
        shutil.copytree(os.path.join(ROOT, "install"), os.path.join(cls.app, "install"))
        cls.api = os.path.join(cls.dir, "api.py")
        with open(cls.api, "w") as fh:
            fh.write(API)
        subprocess.run(["ip", "netns", "del", NETNS], capture_output=True)
        subprocess.run(["ip", "netns", "add", NETNS], check=True)
        cls.ns("ip", "link", "set", "lo", "up")
        cls.web = subprocess.Popen(["ip", "netns", "exec", NETNS, sys.executable, "-m", "http.server", "18080",
                                    "--bind", "127.0.0.1", "--directory", cls.www],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.proc = None
        cls.log = os.path.join(cls.dir, "fw.log")
        cls.start()
        with open(cls.log) as fh:
            cls.password = [l for l in fh if "password:" in l][0].split("password: ")[1].strip()

    @classmethod
    def tearDownClass(cls):
        cls.stop()
        cls.web.terminate()
        cls.web.wait()
        subprocess.run(["ip", "netns", "del", NETNS], capture_output=True)
        shutil.rmtree(cls.dir, True)

    @classmethod
    def ns(cls, *cmd):
        return subprocess.run(["ip", "netns", "exec", NETNS] + list(cmd), capture_output=True, text=True)

    @classmethod
    def start(cls, wait=True):
        """Start the firewall the way the system service does: through the launcher."""
        env = dict(os.environ, ZG_APP=cls.app, ZG_DATA=cls.data)
        with open(cls.log, "a") as log:
            cls.proc = subprocess.Popen(
                ["ip", "netns", "exec", NETNS, "sh", os.path.join(cls.app, "install", "launch.sh"),
                 "--listen", "127.0.0.1:18443", "--insecure-http"],
                env=env, stdout=log, stderr=subprocess.STDOUT)
        if wait:
            cls.wait_up()

    @classmethod
    def stop(cls):
        if cls.proc and cls.proc.poll() is None:
            cls.proc.terminate()
            cls.proc.wait(timeout=10)

    @classmethod
    def call(cls, *steps):
        out = cls.ns(sys.executable, cls.api, BASE, json.dumps([list(s) for s in steps]))
        return json.loads(out.stdout)

    @classmethod
    def wait_up(cls, seconds=30):
        end = time.time() + seconds
        while time.time() < end:
            if cls.call(("GET", "/api/brand", None))[0][0] == 200:
                return True
            time.sleep(0.3)
        raise AssertionError("the firewall did not come up")

    def session(self, *steps):
        login = ("POST", "/api/login", {"username": "admin", "password": self.password})
        return self.call(login, *steps)[1:]

    def version(self):
        return self.session(("GET", "/api/session", None))[0][1]["version"]

    def wait_version(self, wanted, seconds=40):
        end = time.time() + seconds
        while time.time() < end:
            try:
                if self.version() == wanted:
                    return
            except (KeyError, IndexError, ValueError):
                pass
            time.sleep(0.5)
        self.fail("version %s never came up" % wanted)

    def test_1_refuses_forged_updates(self):
        start = self.version()
        publish(self.dir, self.www, "9.0.0", seed=OTHER_SEED, url=LIVE_URL)
        code, data = self.session(("POST", "/api/update/install", {}))[0]
        self.assertEqual(code, 400)
        self.assertIn("not signed by the vendor", data["error"])
        publish(self.dir, self.www, "9.0.0", url=LIVE_URL)
        name = [n for n in os.listdir(self.www) if n.endswith(".tar.gz")][0]
        with open(os.path.join(self.www, name), "ab") as fh:
            fh.write(b"extra")
        code, data = self.session(("POST", "/api/update/install", {}))[0]
        self.assertEqual(code, 400)
        self.assertIn("does not match", data["error"])
        self.assertEqual(self.version(), start)

    def test_2_installs_and_restarts_into_new_version(self):
        publish(self.dir, self.www, "9.0.0", url=LIVE_URL)
        check, install = self.session(("POST", "/api/update/check", {}), ("POST", "/api/update/install", {}))
        self.assertEqual(check[1]["available"]["version"], "9.0.0")
        self.assertEqual((install[0], install[1]["installed"], install[1]["restarting"]), (200, "9.0.0", True))
        self.wait_version("9.0.0")
        self.assertIsNone(self.proc.poll(), "the process must survive its own update")
        state = self.session(("GET", "/api/update", None))[0][1]
        self.assertEqual(state["history"][0]["event"], "running")
        self.assertTrue(state["previous_kept"])
        self.assertIn("table inet zonegate", self.ns("nft", "list", "tables").stdout)

    def test_3_goes_back_when_an_update_will_not_start(self):
        self.assertEqual(self.version(), "9.0.0")
        publish(self.dir, self.www, "9.1.0", url=LIVE_URL, breakage='sys.exit("simulated start-up failure")')
        install = self.session(("POST", "/api/update/install", {}))[0]
        self.assertEqual(install[1].get("installed"), "9.1.0")
        self.proc.wait(timeout=30)           # the broken version exits at once
        # The firewall rules stay loaded while the manager is down.
        self.assertIn("table inet zonegate", self.ns("nft", "list", "tables").stdout)
        for _ in range(2):                   # the service manager restarts it: two more failures...
            self.start(wait=False)
            self.proc.wait(timeout=30)
        self.start()                         # ...and the third start restores the previous version
        self.assertEqual(self.version(), "9.0.0")
        state = self.session(("GET", "/api/update", None))[0][1]
        self.assertEqual(state["history"][0]["event"], "rolled-back")
        self.assertIn("previous version was restored", state["error"])
