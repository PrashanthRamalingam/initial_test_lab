"""Signed software updates.

The vendor publishes three files at an HTTPS address: a small manifest
(latest.json), its signature (latest.json.sig) and the package the manifest
names.  The firewall accepts an update only if

  * the manifest carries a valid Ed25519 signature from a key in vendor.json,
  * it is for this product and is newer than what is installed,
  * the package matches the size and SHA-256 hash in the manifest,
  * the package holds nothing but ordinary files inside zonegate/, and
  * the new version passes its own self-test before anything is replaced.

The old version is kept next to the new one.  If the new version fails to
start, the launcher (install/launch.sh) puts the old one back."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
from urllib.parse import urljoin, urlparse

from . import __version__, ed25519, vendor

MAX_MANIFEST = 64 * 1024
MAX_PACKAGE = 30 * 1024 * 1024
MAX_UNPACKED = 120 * 1024 * 1024
VERSION_RE = re.compile(r"^\d{1,4}(\.\d{1,4}){1,3}$")
FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.tar\.gz$")
PACKAGE = "zonegate"


class UpdateError(Exception):
    pass


def version_tuple(text):
    if not VERSION_RE.match(str(text)):
        raise UpdateError("'%s' is not a version number" % text)
    parts = [int(p) for p in str(text).split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def http_fetch(url, limit):
    """Download at most `limit` bytes.  HTTPS only, except for this machine."""
    parsed = urlparse(url)
    local = parsed.hostname in ("127.0.0.1", "localhost")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        raise UpdateError("updates must come from an https address")
    req = urllib.request.Request(url, headers={"User-Agent": "firewall-updater"})
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            data = res.read(limit + 1)
    except Exception as exc:
        raise UpdateError("could not download %s (%s)" % (parsed.path.rsplit("/", 1)[-1] or url, exc))
    if len(data) > limit:
        raise UpdateError("the download is larger than allowed")
    return data


def verify_manifest(raw, signature, keys, product, current):
    """Return the manifest if it is authentic and newer; raise otherwise."""
    try:
        sig = bytes.fromhex(signature.decode("ascii").strip())
    except (ValueError, UnicodeDecodeError):
        raise UpdateError("the update signature is not readable")
    if not any(ed25519.verify(bytes.fromhex(key), raw, sig) for key in keys):
        raise UpdateError("the update is not signed by the vendor; nothing was installed")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise UpdateError("the update description is not readable")
    if not isinstance(manifest, dict) or manifest.get("product") != product:
        raise UpdateError("the update is for a different product")
    version = str(manifest.get("version", ""))
    version_tuple(version)
    if not FILE_RE.match(str(manifest.get("file", ""))):
        raise UpdateError("the update names an unusable package file")
    if not re.match(r"^[0-9a-f]{64}$", str(manifest.get("sha256", ""))):
        raise UpdateError("the update has no package hash")
    size = manifest.get("size")
    if not isinstance(size, int) or not 0 < size <= MAX_PACKAGE:
        raise UpdateError("the update has an unusable package size")
    manifest["notes"] = str(manifest.get("notes", ""))[:2000]
    manifest["newer"] = version_tuple(version) > version_tuple(current)
    return manifest


def unpack(package, target):
    """Extract the package into `target`, refusing anything unusual."""
    total = 0
    try:
        tar = tarfile.open(fileobj=io.BytesIO(package), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError):
        raise UpdateError("the package is not a readable archive")
    with tar:
        members = tar.getmembers()
        if len(members) > 2000:
            raise UpdateError("the package holds too many files")
        for member in members:
            name = member.name
            parts = name.split("/")
            if (name.startswith("/") or parts[0] != PACKAGE or ".." in parts or "" in parts
                    or not (member.isfile() or member.isdir())):
                raise UpdateError("the package holds an entry that is not allowed: %s" % name[:80])
            total += member.size
            if total > MAX_UNPACKED:
                raise UpdateError("the package is too large when unpacked")
        for member in members:
            path = os.path.join(target, *member.name.split("/"))
            if member.isdir():
                os.makedirs(path, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            source = tar.extractfile(member)
            with open(path, "wb") as out:
                shutil.copyfileobj(source, out)
            os.chmod(path, 0o644)
    if not os.path.isfile(os.path.join(target, PACKAGE, "__main__.py")):
        raise UpdateError("the package is incomplete")


class Updater:
    def __init__(self, app_dir, data_dir, settings=None, fetch=http_fetch, restart=None, current=__version__):
        self.app_dir = app_dir
        self.data_dir = data_dir
        self.settings = settings or vendor.load()
        self.fetch = fetch
        self.restart = restart
        self.current = current
        self.lock = threading.Lock()
        self.busy = False
        self._p_state = os.path.join(data_dir, "update-state.json")
        self._p_pending = os.path.join(data_dir, "update-pending")
        self._state = {"checked": 0, "available": None, "error": "", "history": []}
        try:
            with open(self._p_state) as fh:
                self._state.update(json.load(fh))
        except (OSError, ValueError):
            pass

    # -- state --------------------------------------------------------------
    @property
    def configured(self):
        return bool(self.settings["update_url"] and self.settings["update_keys"])

    def _save(self):
        tmp = self._p_state + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self._state, fh)
        os.replace(tmp, self._p_state)

    def _record(self, event, detail=""):
        self._state["history"] = ([{"time": int(time.time()), "event": event, "detail": detail}]
                                  + self._state["history"])[:20]
        self._save()

    def state(self):
        available = self._state["available"]
        if available and version_tuple(available["version"]) <= version_tuple(self.current):
            available = None
        return {
            "version": self.current,
            "configured": self.configured,
            "source": urlparse(self.settings["update_url"]).hostname or "",
            "checked": self._state["checked"],
            "available": available,
            "error": self._state["error"],
            "history": self._state["history"],
            "busy": self.busy,
            "previous_kept": os.path.isdir(os.path.join(self.app_dir, PACKAGE + ".prev")),
        }

    # -- steps --------------------------------------------------------------
    def _manifest(self):
        if not self.configured:
            raise UpdateError("the vendor has not set an update address for this product")
        url = self.settings["update_url"]
        raw = self.fetch(url, MAX_MANIFEST)
        signature = self.fetch(url + ".sig", 1024)
        return verify_manifest(raw, signature, self.settings["update_keys"], self.settings["product"], self.current)

    def check(self):
        """Ask the vendor's server whether a newer version exists."""
        with self.lock:
            self._state["checked"] = int(time.time())
            try:
                manifest = self._manifest()
            except UpdateError as exc:
                self._state["error"] = str(exc)
                self._save()
                raise
            self._state["error"] = ""
            self._state["available"] = ({k: manifest[k] for k in ("version", "notes", "size")}
                                        if manifest["newer"] else None)
            self._save()
            return self.state()

    def install(self):
        """Download, verify, self-test and switch to the newest version."""
        with self.lock:
            self.busy = True
            try:
                return self._install()
            except UpdateError as exc:
                self._state["error"] = str(exc)
                self._record("failed", str(exc))
                raise
            finally:
                self.busy = False

    def _install(self):
        manifest = self._manifest()
        if not manifest["newer"]:
            raise UpdateError("version %s is already installed" % self.current)
        if not os.access(self.app_dir, os.W_OK):
            raise UpdateError("the installation folder cannot be written")
        version = manifest["version"]
        package = self.fetch(urljoin(self.settings["update_url"], manifest["file"]), MAX_PACKAGE)
        if len(package) != manifest["size"] or hashlib.sha256(package).hexdigest() != manifest["sha256"]:
            raise UpdateError("the package does not match its signed description; nothing was installed")

        live = os.path.join(self.app_dir, PACKAGE)
        staging = os.path.join(self.app_dir, PACKAGE + ".new")
        previous = os.path.join(self.app_dir, PACKAGE + ".prev")
        shutil.rmtree(staging, True)
        os.makedirs(staging)
        try:
            unpack(package, staging)
            self._selftest(staging, version)
            # Switch.  Both renames stay inside one folder, so each is atomic.
            shutil.rmtree(previous, True)
            os.rename(live, previous)
            try:
                os.rename(os.path.join(staging, PACKAGE), live)
            except OSError:
                os.rename(previous, live)
                raise UpdateError("could not put the new version in place")
        finally:
            shutil.rmtree(staging, True)
        with open(self._p_pending, "w") as fh:
            fh.write("0\n")
        self._state["available"] = None
        self._state["error"] = ""
        self._record("installed", "%s -> %s" % (self.current, version))
        if self.restart:
            threading.Timer(1.0, self.restart).start()
        return {"installed": version, "restarting": bool(self.restart)}

    def _selftest(self, staging, version):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        try:
            proc = subprocess.run([sys.executable, "-m", PACKAGE, "selftest", "--expect", version],
                                  cwd=staging, env=env, capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UpdateError("the new version could not be tested (%s)" % type(exc).__name__)
        if proc.returncode != 0:
            last = (proc.stderr.strip() or proc.stdout.strip()).splitlines()[-1:] or ["no output"]
            raise UpdateError("the new version failed its self-test and was not installed: %s" % last[0][:200])

    # -- start-up -----------------------------------------------------------
    def started_ok(self):
        """Called once the new process is serving: the update has succeeded."""
        rollback = os.path.join(self.data_dir, "update-rolled-back")
        if os.path.exists(rollback):
            os.remove(rollback)
            self._state["error"] = "The last update did not start and the previous version was restored."
            self._record("rolled-back", "restored %s" % self.current)
        if os.path.exists(self._p_pending):
            os.remove(self._p_pending)
            self._record("running", self.current)

    def loop(self, wanted, idle, interval=900):
        """Background thread: check daily; install at the chosen hour if asked."""
        while True:
            try:
                cfg = wanted()
                if self.configured and cfg["auto_check"]:
                    if time.time() - self._state["checked"] > 20 * 3600:
                        self.check()
                    if (cfg["auto_install"] and self.state()["available"] and idle()
                            and time.localtime().tm_hour == cfg["hour"]):
                        self.install()
            except Exception:
                pass
            time.sleep(interval)
