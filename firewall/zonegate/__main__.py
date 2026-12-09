"""Command line entry point: python3 -m zonegate <command>."""

import argparse
import getpass
import json
import os
import shutil
import signal
import sys

from . import __version__, model, vendor
from .auth import Auth, password_problem
from .compiler import LOG_GROUP, compile_ruleset
from .engine import DryRunBackend, Engine, NftBackend
from .feeds import FeedStore
from .identity import Identity
from .nflog import TrafficLog
from .portal import build_portal
from .server import build_server, ensure_certificate
from .ips import RuleStore
from .services import NoServices, ServiceManager
from .updater import Updater


def cmd_run(args):
    host, _, port = args.listen.rpartition(":")
    host, port = host or "0.0.0.0", int(port)
    os.makedirs(args.data, mode=0o700, exist_ok=True)

    if args.dry_run:
        backend = DryRunBackend()
    else:
        if os.geteuid() != 0:
            sys.exit("The firewall manager must run as root to manage the firewall (or use --dry-run).")
        if not shutil.which("nft"):
            sys.exit("The 'nft' command was not found. Install nftables (or use --dry-run).")
        backend = NftBackend()

    store = FeedStore(args.data)
    signatures = RuleStore(args.data)
    services = (NoServices(args.data, signatures) if args.dry_run
                else ServiceManager(args.data, store, signatures, resolv=args.resolv_conf))
    portal_host, _, portal_port = args.portal_listen.rpartition(":")
    portal_host, portal_port = portal_host or "0.0.0.0", int(portal_port)
    identity = Identity(args.data, backend.add_element, backend.del_element)
    engine = Engine(args.data, backend, mgmt_port=port, services=services, store=store, identity=identity,
                    portal_port=portal_port, inspect_hook=args.inspect_hook != "external")
    auth = Auth(args.data)
    first_password = auth.ensure_admin()

    traffic = TrafficLog(LOG_GROUP, os.path.join(args.data, "traffic.log"))

    def add_user(record):
        name = identity.who(engine.running, record.get("src", ""))
        if name:
            record["user"] = name
    traffic.enrich = add_user
    # Threats the inspection engine reports; the same store as the traffic
    # log, fed from the engine's event file instead of the kernel.
    threats = TrafficLog(0, os.path.join(args.data, "threats.log"), keep=2000)
    threats.enrich = add_user
    if args.dry_run:
        traffic.error = "traffic logging is off in dry-run mode"
    else:
        traffic.start()
        services.watch_blocked(traffic.add)
        services.ips.watch(threats.add)

    if not engine.boot():
        print("WARNING: %s" % engine.last_error, flush=True)

    if not args.dry_run:
        def feed_loop():
            # Refresh downloaded block lists once a day; check every 15 minutes.
            # Schedules are stored by the kernel as clock offsets, so reload
            # when the clock's offset changes (summer and winter time).
            import time
            offset = time.localtime().tm_gmtoff
            while True:
                try:
                    changed = store.update(engine.running)
                    changed = signatures.update(engine.running, services.ips.version()) or changed
                    now_offset = time.localtime().tm_gmtoff
                    if changed or now_offset != offset:
                        offset = now_offset
                        engine.refresh()
                except Exception:
                    pass
                time.sleep(900)

        import threading
        threading.Thread(target=feed_loop, daemon=True).start()

    cert = key = None
    if not args.insecure_http:
        if args.cert and args.key:
            cert, key = args.cert, args.key
        else:
            try:
                cert, key = ensure_certificate(args.data)
            except Exception as exc:
                sys.exit("Could not create a TLS certificate (%s). Pass --cert/--key or --insecure-http." % exc)

    def restart():
        # Replace this process with the newly installed version.
        try:
            httpd.server_close()
        finally:
            os.execv(sys.executable, [sys.executable, "-m", "zonegate"] + sys.argv[1:])

    app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    updater = Updater(app_dir, args.data, restart=None if args.dry_run else restart)
    httpd = build_server(engine, auth, traffic, host, port, cert, key, updater, threats)
    updater.started_ok()
    if not args.dry_run:
        import threading
        try:
            portal = build_portal(engine, identity, portal_host, portal_port, cert, key)
            threading.Thread(target=portal.serve_forever, daemon=True).start()
        except OSError as exc:
            print("WARNING: the user sign-in page could not start on port %d: %s" % (portal_port, exc), flush=True)
    if not args.dry_run:
        import threading
        threading.Thread(target=updater.loop, daemon=True, args=(
            lambda: engine.running["system"]["updates"],
            lambda: engine.status().get("provisional_seconds_left") is None)).start()
    scheme = "https" if cert else "http"
    print("%s %s%s" % (vendor.product(), __version__, "  [DRY RUN - no rules are loaded]" if args.dry_run else ""), flush=True)
    print("Web interface: %s://%s:%d/" % (scheme, host, port), flush=True)
    if first_password:
        print("First start: sign in as 'admin' with password: %s" % first_password, flush=True)
        print("Change it under Settings after signing in.", flush=True)

    # The ruleset is deliberately left loaded on exit: if the management
    # process stops, the firewall keeps enforcing the last applied rules.
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        services.stop()
        services.ips.stop()
        services.net.stop()


def cmd_passwd(args):
    os.makedirs(args.data, mode=0o700, exist_ok=True)
    password = getpass.getpass("New password for %s: " % args.user)
    problem = password_problem(password)
    if problem:
        sys.exit(problem)
    if getpass.getpass("Repeat: ") != password:
        sys.exit("passwords do not match")
    Auth(args.data).set_password(args.user, password)
    print("Password set for %s." % args.user)


def cmd_compile(args):
    with open(args.file) as fh:
        cfg = model.normalize(json.load(fh))
    errors, warnings = model.validate(cfg)
    for item in warnings:
        print("warning: %s: %s" % (item["where"], item["message"]), file=sys.stderr)
    if errors:
        for item in errors:
            print("error: %s: %s" % (item["where"], item["message"]), file=sys.stderr)
        sys.exit(1)
    text, notes = compile_ruleset(cfg, args.mgmt_port, FeedStore(args.data) if os.path.isdir(args.data) else None)
    for note in notes:
        print("note: %s" % note, file=sys.stderr)
    sys.stdout.write(text)


def cmd_selftest(args):
    """Prove that this copy of the program is complete and works.  An update
    is only installed after its own self-test has passed."""
    import importlib
    for name in ("apps", "auth", "compiler", "ed25519", "engine", "feeds", "health", "identity", "ips", "matcher",
                 "model", "netcfg", "nflog", "portal", "server", "services", "tail", "updater", "vendor", "vpn"):
        importlib.import_module("zonegate." + name)
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("index.html", "app.js", "style.css", "portal.html", "portal.js"):
        if os.path.getsize(os.path.join(here, "ui", name)) < 100:
            sys.exit("interface file %s is damaged" % name)
    cfg = model.normalize(model.default_config())
    errors, _ = model.validate(cfg)
    if errors:
        sys.exit("the default configuration is not valid")
    text, _ = compile_ruleset(cfg, 8443)
    if "table inet" not in text:
        sys.exit("the rule compiler produced nothing")
    if args.expect and args.expect != __version__:
        sys.exit("version is %s, expected %s" % (__version__, args.expect))
    print("self-test passed: %s %s" % (vendor.product(), __version__))


def cmd_flush(args):
    ok, msg = NftBackend().flush()
    print("Firewall table removed; this machine is no longer filtering." if ok else "Nothing removed: %s" % msg)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="zonegate", description="%s firewall %s" % (vendor.product(), __version__))
    parser.add_argument("--data", default="/var/lib/zonegate", help="state directory (default: %(default)s)")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="start the firewall manager and web interface")
    run.add_argument("--listen", default="0.0.0.0:8443", help="address:port for the web interface")
    run.add_argument("--portal-listen", default="0.0.0.0:8444", help="address:port for the user sign-in page")
    run.add_argument("--inspect-hook", choices=("kernel", "external"), default="kernel",
                     help="how traffic reaches the inspection engine: 'kernel' adds the queue rule to the "
                          "firewall table (default); 'external' leaves that to a rule you add yourself, for "
                          "kernels whose nftables cannot queue")
    run.add_argument("--resolv-conf", default="/etc/resolv.conf",
                     help="file that receives the provider's DNS servers when systemd-resolved is not in use")
    run.add_argument("--dry-run", action="store_true", help="do not touch the kernel; try the interface safely")
    run.add_argument("--insecure-http", action="store_true", help="serve plain HTTP (testing only)")
    run.add_argument("--cert", help="TLS certificate file (PEM)")
    run.add_argument("--key", help="TLS private key file (PEM)")
    run.set_defaults(func=cmd_run)

    passwd = sub.add_parser("passwd", help="set an administrator password")
    passwd.add_argument("user", nargs="?", default="admin")
    passwd.set_defaults(func=cmd_passwd)

    comp = sub.add_parser("compile", help="validate a config file and print its nftables ruleset")
    comp.add_argument("file")
    comp.add_argument("--mgmt-port", type=int, default=8443)
    comp.set_defaults(func=cmd_compile)

    selftest = sub.add_parser("selftest", help="check that this installation is complete and working")
    selftest.add_argument("--expect", help="fail unless this is the given version")
    selftest.set_defaults(func=cmd_selftest)

    flush = sub.add_parser("flush", help="remove the firewall table from the kernel")
    flush.set_defaults(func=cmd_flush)

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return
    args.func(args)


if __name__ == "__main__":
    main()
