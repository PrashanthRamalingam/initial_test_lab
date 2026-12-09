"""Management web server: JSON API plus the static web interface."""

import json
import os
import socket
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__, model, vendor
from .auth import password_problem, totp_uri
from .engine import CommitError
from .matcher import trace
from . import ips as ipslib
from . import vpn as vpnlib

UI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
MAX_BODY = 2 * 1024 * 1024
COOKIE = "zg_session"


class ApiError(Exception):
    def __init__(self, status, message, extra=None):
        super().__init__(message)
        self.status = status
        self.extra = extra or {}


def system_interfaces():
    """Interfaces on this machine with their addresses (best effort)."""
    try:
        proc = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5)
        rows = json.loads(proc.stdout)
        return [
            {
                "name": r.get("ifname", ""),
                "state": r.get("operstate", ""),
                "addresses": [
                    "%s/%s" % (a.get("local"), a.get("prefixlen"))
                    for a in r.get("addr_info", []) if a.get("family") == "inet"
                ],
            }
            for r in rows if r.get("ifname") != "lo"
        ]
    except (OSError, ValueError, subprocess.TimeoutExpired):
        try:
            return [
                {"name": name, "state": "", "addresses": []}
                for _i, name in socket.if_nameindex() if name != "lo"
            ]
        except OSError:
            return []


def make_handler(engine, auth, traffic, secure, updater=None, threats=None):
    import threading

    feed_job = {"running": False}
    signature_job = {"running": False}

    def update_signatures(force):
        """Download the intrusion signatures in the background, then load them."""
        ips = engine.services.ips
        if signature_job["running"] or not ips.live:
            return False
        signature_job["running"] = True

        def work():
            try:
                if ips.store.update(engine.running, ips.version(), force=force):
                    engine.refresh()
            finally:
                signature_job["running"] = False

        threading.Thread(target=work, daemon=True).start()
        return True

    def update_feeds(force):
        if feed_job["running"] or engine.store is None:
            return False
        feed_job["running"] = True

        def work():
            try:
                if engine.store.update(engine.running, force=force):
                    engine.refresh()
            finally:
                feed_job["running"] = False

        threading.Thread(target=work, daemon=True).start()
        return True

    class Handler(BaseHTTPRequestHandler):
        server_version = "firewall"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # keep the console quiet
            pass

        # -- plumbing -------------------------------------------------------
        def _headers(self, status, ctype, length, extra=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            )
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()

        def _json(self, status, data, extra=None):
            body = json.dumps(data).encode()
            self._headers(status, "application/json", len(body), extra)
            self.wfile.write(body)

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise ApiError(400, "bad Content-Length")
            if length > MAX_BODY:
                raise ApiError(413, "request too large")
            if not length:
                return {}
            try:
                data = json.loads(self.rfile.read(length))
            except ValueError:
                raise ApiError(400, "request body is not valid JSON")
            if not isinstance(data, dict):
                raise ApiError(400, "request body must be a JSON object")
            return data

        def _token(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == COOKIE:
                    return value
            return ""

        def _session(self, write):
            sess = auth.session(self._token())
            if not sess:
                raise ApiError(401, "not signed in")
            if write and self.headers.get("X-ZG-CSRF") != sess["csrf"]:
                raise ApiError(403, "missing or wrong CSRF token")
            return sess

        def _cookie(self, token, max_age):
            flags = "; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d" % max_age
            return "%s=%s%s%s" % (COOKIE, token, flags, "; Secure" if secure else "")

        def _dispatch(self, method):
            url = urlparse(self.path)
            path, query = url.path, parse_qs(url.query)
            try:
                if method == "GET" and path in STATIC:
                    name, ctype = STATIC[path]
                    with open(os.path.join(UI_DIR, name), "rb") as fh:
                        body = fh.read()
                    self._headers(200, ctype, len(body))
                    self.wfile.write(body)
                    return
                if not path.startswith("/api/"):
                    raise ApiError(404, "not found")
                result = self._api(method, path[5:], query)
                if result is not None:
                    self._json(200, result)
            except ApiError as exc:
                self._json(exc.status, {"error": str(exc), **exc.extra})
            except (model.ConfigError, CommitError) as exc:
                self._json(400, {"error": str(exc), "errors": getattr(exc, "errors", [])})
            except Exception as exc:  # never leak a traceback to the client
                self._json(500, {"error": "internal error: %s" % type(exc).__name__})

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_PUT(self):
            self._dispatch("PUT")

        # -- API ------------------------------------------------------------
        def _api(self, method, route, query):
            key = (method, route)

            if key == ("POST", "login"):
                data = self._body()
                token, problem, need_code = auth.login(
                    str(data.get("username", "")), str(data.get("password", "")), self.client_address[0],
                    str(data.get("code", "")),
                )
                if not token:
                    if not (need_code and not str(data.get("code", "")).strip()):
                        engine.audit(str(data.get("username", ""))[:40], "login-failed", self.client_address[0])
                    raise ApiError(401, problem, {"need_code": need_code})
                sess = auth.session(token)
                engine.audit(sess["user"], "login", self.client_address[0])
                self._json(200, {"user": sess["user"], "role": sess["role"], "csrf": sess["csrf"]},
                           {"Set-Cookie": self._cookie(token, 8 * 3600)})
                return None
            if key == ("GET", "brand"):
                return {"product": vendor.product()}
            if key == ("POST", "logout"):
                auth.logout(self._token())
                self._json(200, {"ok": True}, {"Set-Cookie": self._cookie("", 0)})
                return None

            sess = self._session(write=method != "GET")
            user = sess["user"]
            is_admin = sess["role"] == "admin"
            own_account = ("password", "account/two-factor/begin", "account/two-factor/enable",
                           "account/two-factor/disable", "test")
            if method != "GET" and not is_admin and route not in own_account:
                raise ApiError(403, "your account is read-only")

            if key == ("GET", "session"):
                return {"user": user, "role": sess["role"], "csrf": sess["csrf"], "version": __version__}
            if key == ("GET", "account"):
                return {"user": user, "role": sess["role"],
                        "two_factor": any(a["name"] == user and a["two_factor"] for a in auth.list())}
            if key == ("POST", "account/two-factor/begin"):
                secret = auth.totp_begin(self._token())
                uri = totp_uri(user, secret, "%s %s" % (vendor.product(), engine.running["system"]["hostname"]))
                return {"secret": secret, "uri": uri, "qr": vpnlib.qr_svg(uri)}
            if key == ("POST", "account/two-factor/enable"):
                problem = auth.totp_enable(self._token(), self._body().get("code", ""))
                if problem:
                    raise ApiError(400, problem)
                engine.audit(user, "two-factor-enabled")
                return {"ok": True}
            if key == ("POST", "account/two-factor/disable"):
                if not auth.check(user, str(self._body().get("password", ""))):
                    raise ApiError(400, "password is wrong")
                auth.totp_disable(user)
                engine.audit(user, "two-factor-disabled")
                return {"ok": True}
            if route.startswith("admins"):
                if not is_admin:
                    raise ApiError(403, "only administrators can manage accounts")
                if key == ("GET", "admins"):
                    return {"admins": auth.list()}
                data = self._body()
                name = str(data.get("name", "")).strip().lower()
                if key == ("POST", "admins"):
                    problem = auth.create(name, str(data.get("password", "")), str(data.get("role", "readonly")))
                elif key == ("POST", "admins/update"):
                    problem = auth.update(name, data.get("role") or None, str(data.get("password") or "") or None,
                                          bool(data.get("reset_two_factor")))
                elif key == ("POST", "admins/delete"):
                    problem = auth.delete(name, user)
                else:
                    raise ApiError(404, "no such API call")
                if problem:
                    raise ApiError(400, problem)
                engine.audit(user, route.replace("/", "-"), name)
                return {"ok": True}
            if key == ("GET", "status"):
                status = engine.status()
                status["traffic_log"] = {"active": traffic.active, "error": traffic.error}
                status["services"] = engine.services.status()
                status["version"] = __version__
                return status
            if route.startswith("update"):
                from .updater import UpdateError
                if updater is None:
                    raise ApiError(400, "software updates are not available in this mode")
                if key == ("GET", "update"):
                    return updater.state()
                if not is_admin:
                    raise ApiError(403, "only administrators can update the software")
                try:
                    if key == ("POST", "update/check"):
                        return updater.check()
                    if key == ("POST", "update/install"):
                        if engine.status().get("provisional_seconds_left") is not None:
                            raise ApiError(400, "confirm or wait out the trial change first")
                        if updater.restart is None:
                            raise ApiError(400, "updates cannot be installed in dry-run mode")
                        result = updater.install()
                        engine.audit(user, "update-installed", result["installed"])
                        return result
                except UpdateError as exc:
                    engine.audit(user, route.replace("/", "-") + "-failed", str(exc))
                    raise ApiError(400, str(exc))
                raise ApiError(404, "no such API call")
            if key == ("GET", "config"):
                which = (query.get("which") or ["candidate"])[0]
                return engine.running if which == "running" else engine.candidate
            if key == ("PUT", "config/candidate"):
                errors, warnings = engine.set_candidate(self._body(), user)
                return {"errors": errors, "warnings": warnings, "config": engine.candidate}
            if key == ("POST", "revert"):
                engine.revert(user)
                return {"ok": True}
            if key == ("GET", "diff"):
                return engine.diff()
            if key == ("POST", "commit"):
                data = self._body()
                result = engine.commit(user, data.get("comment", ""), data.get("confirm_seconds", 0))
                if engine.running["ips"]["enabled"] and engine.services.ips.store.updated() is None:
                    update_signatures(force=False)  # first use: fetch the signatures straight away
                return result
            if key == ("POST", "commit/confirm"):
                engine.confirm(user)
                return {"ok": True}
            if key == ("GET", "versions"):
                return {"versions": engine.versions()}
            if key == ("POST", "versions/load"):
                engine.load_version(self._body().get("id", 0), user)
                return {"ok": True}
            if key == ("GET", "counters"):
                return {"counters": engine.backend.counters()}
            if key == ("GET", "logs"):
                limit = (query.get("limit") or ["200"])[0]
                return {
                    "records": traffic.query(int(limit) if limit.isdigit() else 200, (query.get("q") or [""])[0]),
                    "active": traffic.active,
                    "error": traffic.error,
                }
            if key == ("GET", "ips"):
                status = engine.services.ips.status()
                from .health import system_health
                status.update(updating=signature_job["running"], enabled=engine.running["ips"]["enabled"],
                              self_test_path=ipslib.SELF_TEST_PATH,
                              memory_total=system_health(engine.running, engine.data_dir)["memory_total"])
                return status
            if key == ("POST", "ips/update"):
                if not engine.running["ips"]["enabled"]:
                    raise ApiError(400, "turn intrusion prevention on and apply the change first")
                engine.audit(user, "signatures-update")
                return {"started": update_signatures(force=True)}
            if key == ("GET", "threats"):
                limit = (query.get("limit") or ["200"])[0]
                rows = threats.query(int(limit) if limit.isdigit() else 200, (query.get("q") or [""])[0]) if threats else []
                return {"records": rows, "summary": ipslib.summarise(threats.query(2000) if threats else [])}
            if key == ("POST", "test"):
                data = self._body()
                which = engine.running if data.get("which") == "running" else engine.candidate
                errors, _ = model.validate(which)
                if errors:
                    raise ApiError(400, "fix the configuration errors before testing", {"errors": errors})
                return trace(which, data)
            if key == ("GET", "ruleset"):
                errors, _ = model.validate(engine.running)
                return {"text": "" if errors else engine.compile(engine.running)[0]}
            if key == ("GET", "interfaces"):
                # Interfaces that exist, plus those the draft is about to create.
                rows = system_interfaces()
                have = {r["name"] for r in rows}
                rows += [{"name": e["name"], "state": "", "addresses": []}
                         for e in engine.candidate["network"]["interfaces"] if e["name"] not in have]
                return {"interfaces": rows}
            if key == ("GET", "network"):
                which = engine.running if (query.get("which") or ["running"])[0] == "running" else engine.candidate
                return engine.services.net.status(which)
            if key == ("POST", "network/password"):
                # A provider password is kept apart from the configuration, so
                # it never shows up in exports, history or to read-only users.
                data = self._body()
                name = str(data.get("name", "")).strip()
                password = str(data.get("password", ""))
                if not model.IFACE_RE.match(name):
                    raise ApiError(400, "unknown connection")
                if not password or len(password) > 128 or any(ord(c) < 32 for c in password):
                    raise ApiError(400, "enter the password from your provider (up to 128 characters)")
                engine.services.net.set_secret(name, password)
                engine.audit(user, "connection-password-set", name)
                return {"saved": True}
            if key == ("GET", "vpn/status"):
                wg = engine.services.wg
                return {
                    "users": wg.status(engine.running) if wg else [],
                    "public_key": wg.public_key() if wg else "",
                }
            if key == ("POST", "vpn/users"):
                # Create a VPN user in the candidate and hand out the profile once.
                data = self._body()
                wg = engine.services.wg
                if wg is None:
                    raise ApiError(400, "the VPN is not available in this mode")
                name = str(data.get("name", "")).strip()
                with engine.lock:
                    cfg = model.clone(engine.candidate)
                    settings = cfg["vpn"]
                    if not model.NAME_RE.match(name) or any(p["name"] == name for p in settings["peers"]):
                        raise ApiError(400, "choose a unique name of letters, digits, '.', '_' or '-'")
                    try:
                        address = vpnlib.next_free_address(settings)
                    except ValueError:
                        raise ApiError(400, "fix the VPN network address first")
                    if not address:
                        raise ApiError(400, "the VPN network has no free addresses left")
                    private, public = vpnlib.generate_keypair()
                    settings["peers"].append({"name": name, "public_key": public, "address": address, "enabled": True})
                    engine.set_candidate(cfg, user)
                profile = vpnlib.client_profile(settings, wg.public_key(), private, address)
                engine.audit(user, "vpn-user-created", name)
                return {"name": name, "address": address, "profile": profile, "qr": vpnlib.qr_svg(profile)}
            if key == ("GET", "dhcp/leases"):
                return {"leases": engine.services.leases()}
            if key == ("GET", "insights"):
                return traffic.summary()
            if key == ("GET", "health"):
                from .health import system_health
                return system_health(engine.running, engine.data_dir)
            if key == ("GET", "apps/catalog"):
                from .apps import CATALOG as APP_CATALOG
                return {"catalog": APP_CATALOG}
            if route.startswith("users/"):
                identity = engine.identity
                if identity is None:
                    raise ApiError(400, "user sign-in is not available in this mode")
                cfg = engine.running
                if key == ("GET", "users/status"):
                    sessions = identity.sessions(cfg)
                    return {
                        "portal_port": engine.portal_port,
                        "users": [{
                            "name": u["name"],
                            "has_password": identity.has_password(u["name"]),
                            "signed_in": [s for s in sessions if s["user"] == u["name"]],
                        } for u in cfg["users"]],
                    }
                data = self._body()
                if key == ("POST", "users/password"):
                    name = str(data.get("name", "")).strip().lower()
                    problem = identity.set_password(cfg, name, str(data.get("password", "")))
                    if problem:
                        raise ApiError(400, problem)
                    engine.audit(user, "user-password-set", name)
                    return {"ok": True}
                if key == ("POST", "users/sign-out"):
                    identity.logout(cfg, str(data.get("ip", "")))
                    engine.audit(user, "user-signed-out", str(data.get("ip", ""))[:40])
                    return {"ok": True}
                raise ApiError(404, "no such API call")
            if key == ("GET", "feeds"):
                store = engine.store
                return {
                    "feeds": store.info(engine.running) if store else [],
                    "updating": feed_job["running"],
                }
            if key == ("GET", "feeds/catalog"):
                from .feeds import CATALOG
                return {"catalog": CATALOG}
            if key == ("POST", "feeds/update"):
                return {"started": update_feeds(force=True)}
            if key == ("POST", "feeds/upload"):
                data = self._body()
                if engine.store is None:
                    raise ApiError(400, "lists are not available in this mode")
                count = engine.store.save(str(data.get("kind", "")), str(data.get("name", "")), str(data.get("text", "")))
                engine.refresh()
                engine.audit(user, "feed-upload", "%s %s (%d entries)" % (data.get("kind"), data.get("name"), count))
                return {"entries": count}
            if key == ("POST", "password"):
                data = self._body()
                new = str(data.get("new", ""))
                if not auth.check(user, str(data.get("old", ""))):
                    raise ApiError(400, "current password is wrong")
                problem = password_problem(new)
                if problem:
                    raise ApiError(400, problem)
                auth.set_password(user, new)
                engine.audit(user, "password-changed")
                self._json(200, {"ok": True}, {"Set-Cookie": self._cookie("", 0)})
                return None
            raise ApiError(404, "no such API call")

    return Handler


def ensure_certificate(data_dir):
    """Create a self-signed certificate on first start; return (cert, key)."""
    cert, key = os.path.join(data_dir, "tls-cert.pem"), os.path.join(data_dir, "tls-key.pem")
    if os.path.exists(cert) and os.path.exists(key):
        return cert, key
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825",
         "-subj", "/CN=zonegate", "-keyout", key, "-out", cert],
        check=True, capture_output=True, timeout=60,
    )
    os.chmod(key, 0o600)
    return cert, key


def build_server(engine, auth, traffic, host, port, cert=None, key=None, updater=None, threats=None):
    handler = make_handler(engine, auth, traffic, secure=bool(cert), updater=updater, threats=threats)
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd
