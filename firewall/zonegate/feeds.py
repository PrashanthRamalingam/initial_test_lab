"""Downloaded lists: blocked domains for the DNS filter, blocked addresses
for the IP blocklist (threat feeds and country lists).

Feed contents are data, not configuration: they change daily without a
commit.  Each feed is stored as one normalised text file in <data>/feeds.
"""

import os
import re
import threading
import time
import urllib.request

from . import model

MAX_BYTES = 64 * 1024 * 1024
MAX_AGE = 24 * 3600
SKIP_DOMAINS = {"localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0"}
# Never let a downloaded list block private, loopback or multicast space:
# one bad feed entry must not cut off the local network.
PROTECTED = model.merge_ranges([model.parse_address(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
)])
_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$")

# Free lists offered in the interface.  "commercial" is "yes" only where the
# publisher's licence clearly allows use in a product that is sold; "check"
# means the list is free but its terms must be read (or permission obtained)
# before it is enabled by default in something you sell.
CATALOG = [
    {"kind": "addresses", "name": "feodo-tracker", "title": "Botnet control servers",
     "publisher": "abuse.ch Feodo Tracker", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
     "terms": "CC0: free for commercial and non-commercial use", "commercial": "yes"},
    {"kind": "addresses", "name": "spamhaus-drop", "title": "Hijacked and criminal networks",
     "publisher": "Spamhaus DROP", "url": "https://www.spamhaus.org/drop/drop.txt",
     "terms": "Free under Spamhaus terms; credit required when used in a product", "commercial": "check"},
    {"kind": "addresses", "name": "et-compromised", "title": "Known compromised hosts",
     "publisher": "Emerging Threats", "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
     "terms": "Free; licence for product use is not clearly stated", "commercial": "check"},
    {"kind": "domains", "name": "stevenblack", "title": "Advertising and malware sites",
     "publisher": "StevenBlack unified hosts", "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
     "terms": "MIT licence; combines several third-party lists", "commercial": "yes"},
    {"kind": "domains", "name": "urlhaus", "title": "Sites that distribute malware",
     "publisher": "abuse.ch URLhaus", "url": "https://urlhaus.abuse.ch/downloads/hostfile/",
     "terms": "Free under fair use; commercial use may need a licence from Spamhaus", "commercial": "check"},
]


def parse_domains(text):
    """Accepts hosts files, plain domain lists and ||domain^ filter lines."""
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if not line or line.startswith("!"):
            continue
        if line.startswith("||"):
            line = line[2:].split("^", 1)[0]
        parts = line.split()
        name = parts[1] if len(parts) > 1 and (model.single_ip(parts[0]) or ":" in parts[0]) else parts[0]
        name = name.rstrip(".")
        if "." in name and name not in SKIP_DOMAINS and model.DOMAIN_RE.match(name) and not model.single_ip(name):
            out.add(name)
    return sorted(out)


def parse_addresses(text):
    """Accepts one address, network or range per line; ignores the rest."""
    out = []
    for line in text.splitlines():
        line = re.split(r"[#;]", line, maxsplit=1)[0].strip()
        if not line:
            continue
        token = line.replace(" - ", "-").split()[0]
        try:
            out.append(model.parse_address(token))
        except model.ConfigError:
            continue
    return model.subtract_ranges(model.merge_ranges(out), PROTECTED)


def wanted(cfg):
    """Feeds the configuration needs: [(kind, name, url)]."""
    out = []
    if cfg["dns"]["enabled"] and cfg["dns"]["filter"]["enabled"]:
        out += [("domains", f["name"], f["url"]) for f in cfg["dns"]["filter"]["feeds"] if f["enabled"]]
    if cfg["blocklist"]["enabled"]:
        out += [("addresses", f["name"], f["url"]) for f in cfg["blocklist"]["feeds"] if f["enabled"]]
        out += [
            ("addresses", "country-" + cc, cfg["blocklist"]["country_url"].replace("{cc}", cc))
            for cc in cfg["blocklist"]["countries"]
        ]
    return out


class FeedStore:
    def __init__(self, data_dir):
        self.dir = os.path.join(data_dir, "feeds")
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.lock = threading.Lock()
        self.errors = {}

    def _path(self, kind, name):
        if kind not in ("domains", "addresses") or not _SAFE.match(name):
            raise model.ConfigError("invalid feed name")
        return os.path.join(self.dir, "%s-%s.txt" % (kind, name))

    def _read(self, kind, name):
        try:
            with open(self._path(kind, name)) as fh:
                return fh.read().split()
        except OSError:
            return []

    def domains(self, name):
        return self._read("domains", name)

    def addresses(self, name):
        out = []
        for line in self._read("addresses", name):
            lo, _, hi = line.partition("-")
            out.append((int(lo), int(hi or lo)))
        return out

    def save(self, kind, name, text):
        """Parse raw list text and store it; return the number of entries."""
        if kind == "domains":
            lines = parse_domains(text)
        else:
            lines = ["%d-%d" % r for r in parse_addresses(text)]
        path = self._path(kind, name)
        with self.lock:
            with open(path + ".tmp", "w") as fh:
                fh.write("\n".join(lines) + ("\n" if lines else ""))
            os.replace(path + ".tmp", path)
            self.errors.pop((kind, name), None)
        return len(lines)

    def fetch(self, kind, name, url):
        try:
            if not model.URL_RE.match(url):
                raise ValueError("not an http(s) address")
            req = urllib.request.Request(url, headers={"User-Agent": "zonegate-feed-updater"})
            with urllib.request.urlopen(req, timeout=60) as res:
                raw = res.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("list is larger than 64 MB")
            count = self.save(kind, name, raw.decode("utf-8", "replace"))
            if not count:
                raise ValueError("the list contained no usable entries")
            return count
        except Exception as exc:  # a broken feed must never break the firewall
            self.errors[(kind, name)] = str(exc)[:200]
            return None

    def info(self, cfg):
        out = []
        for kind, name, url in wanted(cfg):
            path = self._path(kind, name)
            exists = os.path.exists(path)
            out.append({
                "kind": kind, "name": name, "url": url,
                "entries": len(self._read(kind, name)) if exists else 0,
                "updated": int(os.path.getmtime(path)) if exists else None,
                "error": self.errors.get((kind, name), ""),
            })
        return out

    def update(self, cfg, force=False):
        """Download feeds that are missing or stale; return True if any changed."""
        changed = False
        for kind, name, url in wanted(cfg):
            path = self._path(kind, name)
            fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < MAX_AGE
            if force or not fresh:
                if self.fetch(kind, name, url) is not None:
                    changed = True
        return changed


def blocked_domains(cfg, store):
    """Domains the DNS filter should answer with a null address."""
    flt = cfg["dns"]["filter"]
    if not (cfg["dns"]["enabled"] and flt["enabled"]):
        return []
    names = set(flt["block"]) | set(model.app_domains(cfg, flt["block_apps"]))
    if store is not None:
        for feed in flt["feeds"]:
            if feed["enabled"]:
                names.update(store.domains(feed["name"]))
    return sorted(names - set(flt["allow"]))


def blocked_ranges(cfg, store):
    """Address ranges the IP blocklist should drop."""
    bl = cfg["blocklist"]
    if not bl["enabled"]:
        return []
    ranges = [model.parse_address(a) for a in bl["block"]]
    if store is not None:
        for feed in bl["feeds"]:
            if feed["enabled"]:
                ranges.extend(store.addresses(feed["name"]))
        for cc in bl["countries"]:
            ranges.extend(store.addresses("country-" + cc))
    allow = model.merge_ranges([model.parse_address(a) for a in bl["allow"]])
    return model.subtract_ranges(model.merge_ranges(ranges), allow)
