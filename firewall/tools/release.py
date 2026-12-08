#!/usr/bin/env python3
"""Vendor tool: make signed update packages.

  python3 tools/release.py keygen KEYFILE
      Create your signing key.  Keep KEYFILE secret and backed up, off any
      firewall and out of any repository.  Prints the matching public key.

  python3 tools/release.py set --product NAME --url URL --public-key HEX
      Write your product name, update address and public key into
      zonegate/vendor.json (do this once, before building).

  python3 tools/release.py build KEYFILE [--out dist] [--notes "what changed"]
      Package the current zonegate/ folder and write three files to upload
      to the update address: latest.json, latest.json.sig and the package.

  python3 tools/release.py verify DIR
      Check a built release the way a firewall would.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from zonegate import ed25519, updater, vendor  # noqa: E402

VENDOR = os.path.join(ROOT, "zonegate", "vendor.json")


def read_key(path):
    with open(path) as fh:
        seed = bytes.fromhex(fh.read().strip())
    if len(seed) != 32:
        sys.exit("%s does not hold a signing key" % path)
    return seed


def cmd_keygen(args):
    if os.path.exists(args.keyfile):
        sys.exit("%s already exists; refusing to overwrite a signing key" % args.keyfile)
    seed = secrets.token_bytes(32)
    fd = os.open(args.keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(seed.hex() + "\n")
    print("Signing key written to %s. Keep it secret and keep a backup:" % args.keyfile)
    print("anyone who has it can publish updates to your customers' firewalls,")
    print("and if you lose it you can no longer update them.")
    print("Public key: %s" % ed25519.public_key(seed).hex())


def cmd_set(args):
    with open(VENDOR) as fh:
        data = json.load(fh)
    if args.product:
        data["product"] = args.product
    if args.url is not None:
        data["update_url"] = args.url
    if args.public_key:
        key = args.public_key.strip().lower()
        if key not in data["update_keys"]:
            data["update_keys"].append(key)
    with open(VENDOR, "w") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    loaded = vendor.load(VENDOR)
    if loaded["product"] != data["product"] or len(loaded["update_keys"]) != len(data["update_keys"]):
        sys.exit("vendor.json was written but a value in it is not usable; check the name and key")
    print(json.dumps(loaded, indent=2))


def build_package(base):
    """A reproducible tar.gz of the package folder (sorted, fixed times and owners)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for folder, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for name in sorted(files):
                if name.endswith(".pyc"):
                    continue
                path = os.path.join(folder, name)
                info = tarfile.TarInfo("zonegate/" + os.path.relpath(path, base).replace(os.sep, "/"))
                info.size = os.path.getsize(path)
                info.mode = 0o644
                with open(path, "rb") as fh:
                    tar.addfile(info, fh)
    packed = io.BytesIO()
    with gzip.GzipFile(fileobj=packed, mode="wb", mtime=0) as gz:
        gz.write(raw.getvalue())
    return packed.getvalue()


def build_release(package_dir, seed, out, notes=""):
    """Write the package, latest.json and latest.json.sig for the program in
    package_dir.  Returns (settings, version, package file name, size)."""
    settings = vendor.load(os.path.join(package_dir, "vendor.json"))
    with open(os.path.join(package_dir, "__init__.py")) as fh:
        version = re.search(r'__version__\s*=\s*"([^"]+)"', fh.read()).group(1)
    updater.version_tuple(version)
    public = ed25519.public_key(seed).hex()
    if public not in settings["update_keys"]:
        raise SystemExit("This key's public half (%s) is not in vendor.json.\n"
                         "Firewalls built from this folder would reject the update. Run 'set --public-key' first." % public)
    package = build_package(package_dir)
    slug = "".join(c if c.isalnum() else "-" for c in settings["product"].lower()).strip("-") or "firewall"
    name = "%s-%s.tar.gz" % (slug, version)
    manifest = json.dumps({
        "product": settings["product"], "version": version, "file": name,
        "sha256": hashlib.sha256(package).hexdigest(), "size": len(package), "notes": notes,
    }, indent=2).encode() + b"\n"
    os.makedirs(out, exist_ok=True)
    for filename, data in ((name, package), ("latest.json", manifest),
                           ("latest.json.sig", ed25519.sign(seed, manifest).hex().encode() + b"\n")):
        with open(os.path.join(out, filename), "wb") as fh:
            fh.write(data)
    return settings, version, name, len(package)


def cmd_build(args):
    settings, version, name, size = build_release(os.path.join(ROOT, "zonegate"), read_key(args.keyfile),
                                                  args.out, args.notes)
    print("Built %s %s (%d bytes). Upload these three files from %s/ to your update address:" % (
        settings["product"], version, size, args.out))
    print("  latest.json  latest.json.sig  %s" % name)
    if not settings["update_url"]:
        print("NOTE: vendor.json has no update address yet, so firewalls built from it will not look for updates.")


def cmd_verify(args):
    settings = vendor.load(VENDOR)
    with open(os.path.join(args.dir, "latest.json"), "rb") as fh:
        raw = fh.read()
    with open(os.path.join(args.dir, "latest.json.sig"), "rb") as fh:
        sig = fh.read()
    try:
        manifest = updater.verify_manifest(raw, sig, settings["update_keys"], settings["product"], "0.0")
    except updater.UpdateError as exc:
        sys.exit("REJECTED: %s" % exc)
    with open(os.path.join(args.dir, manifest["file"]), "rb") as fh:
        package = fh.read()
    if hashlib.sha256(package).hexdigest() != manifest["sha256"] or len(package) != manifest["size"]:
        sys.exit("REJECTED: the package does not match the manifest")
    print("OK: %s %s, signature and package hash are valid." % (manifest["product"], manifest["version"]))


def main():
    parser = argparse.ArgumentParser(description="Build signed update packages")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("keygen"); p.add_argument("keyfile"); p.set_defaults(func=cmd_keygen)
    p = sub.add_parser("set")
    p.add_argument("--product"); p.add_argument("--url"); p.add_argument("--public-key")
    p.set_defaults(func=cmd_set)
    p = sub.add_parser("build"); p.add_argument("keyfile")
    p.add_argument("--out", default=os.path.join(ROOT, "dist")); p.add_argument("--notes", default="")
    p.set_defaults(func=cmd_build)
    p = sub.add_parser("verify"); p.add_argument("dir"); p.set_defaults(func=cmd_verify)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
