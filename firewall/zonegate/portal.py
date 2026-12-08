"""The sign-in page for people on the network (not for administrators).

It listens on its own port, which the firewall opens only to the zones chosen
under Users.  Signing in ties the person's address to their user name for a
few hours, so rules written for users and groups apply to them."""

import json
import os
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import vendor

UI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")
STATIC = {
    "/": ("portal.html", "text/html; charset=utf-8"),
    "/portal.js": ("portal.js", "application/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}


def make_handler(engine, identity):
    class Handler(BaseHTTPRequestHandler):
        server_version = "firewall"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, status, ctype, body):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status, data):
            self._send(status, "application/json", json.dumps(data).encode())

        def _state(self):
            cfg = engine.running
            ip = self.client_address[0]
            session = next((s for s in identity.sessions(cfg) if s["ip"] == ip), None)
            return {
                "product": vendor.product(),
                "enabled": cfg["identity"]["portal"]["enabled"],
                "address": ip,
                "user": session["user"] if session else "",
                "expires": session["expires"] if session else 0,
            }

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in STATIC:
                name, ctype = STATIC[path]
                with open(os.path.join(UI_DIR, name), "rb") as fh:
                    self._send(200, ctype, fh.read())
            elif path == "/api/portal":
                self._json(200, self._state())
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self):
            # A custom header cannot be sent by another site's form, which
            # stops other pages from signing people in or out behind their back.
            if self.headers.get("X-ZG-Portal") != "1":
                return self._json(403, {"error": "bad request"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                data = json.loads(self.rfile.read(length)) if 0 < length <= 4096 else {}
            except ValueError:
                data = {}
            if not isinstance(data, dict):
                data = {}
            cfg = engine.running
            ip = self.client_address[0]
            if self.path == "/api/portal/login":
                name = str(data.get("username", ""))[:40]
                problem = identity.login(cfg, name, str(data.get("password", ""))[:200], ip)
                engine.audit(name.strip().lower() or "?", "user-sign-in" if not problem else "user-sign-in-failed", ip)
                if problem:
                    return self._json(401, {"error": problem})
                return self._json(200, self._state())
            if self.path == "/api/portal/logout":
                if identity.logout(cfg, ip):
                    engine.audit("user", "user-sign-out", ip)
                return self._json(200, self._state())
            return self._json(404, {"error": "not found"})

    return Handler


def build_portal(engine, identity, host, port, cert=None, key=None):
    httpd = ThreadingHTTPServer((host, port), make_handler(engine, identity))
    httpd.daemon_threads = True
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd
