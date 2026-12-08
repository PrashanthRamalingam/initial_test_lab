"""Traffic log: read packets the ruleset logs to an NFLOG group.

Rules log with a prefix of the form ``ZG|<rule>|<action>``.  The kernel hands
the packet header to this reader over a netlink socket; we decode it into one
record per new connection.  Pure standard library, no ulogd needed.
"""

import collections
import json
import os
import socket
import struct
import threading
import time

NETLINK_NETFILTER = 12
NFNL_SUBSYS_ULOG = 4
NFULNL_MSG_PACKET, NFULNL_MSG_CONFIG = 0, 1
NLM_F_REQUEST, NLM_F_ACK = 1, 4
NLMSG_ERROR = 2
CFG_CMD, CFG_MODE, CFG_TIMEOUT = 1, 2, 4
CMD_BIND, CMD_PF_BIND = 1, 3
COPY_PACKET = 2
A_INDEV, A_OUTDEV, A_PAYLOAD, A_PREFIX = 4, 5, 9, 10
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}


def _attr(kind, payload):
    length = 4 + len(payload)
    return struct.pack("=HH", length, kind) + payload + b"\0" * ((4 - length % 4) % 4)


def _config(seq, family, group, attrs):
    body = struct.pack("!BBH", family, 0, group) + attrs
    return struct.pack(
        "=IHHII", 16 + len(body), (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK, seq, 0,
    ) + body


def _ifname(index):
    try:
        return socket.if_indextoname(index)
    except OSError:
        return str(index)


def decode_packet(attrs):
    """NFLOG attributes -> log record dict, or None if it is not ours."""
    prefix = attrs.get(A_PREFIX, b"").split(b"\0")[0].decode("ascii", "replace").strip()
    if not prefix.startswith("ZG|"):
        return None
    parts = prefix.split("|")
    record = {
        "time": time.time(),
        "rule": parts[1] if len(parts) > 1 else "",
        "action": parts[2] if len(parts) > 2 else "",
        "in": _ifname(struct.unpack("!I", attrs[A_INDEV])[0]) if A_INDEV in attrs else "",
        "out": _ifname(struct.unpack("!I", attrs[A_OUTDEV])[0]) if A_OUTDEV in attrs else "",
        "proto": "", "src": "", "dst": "", "sport": None, "dport": None,
    }
    data = attrs.get(A_PAYLOAD, b"")
    if len(data) >= 20 and data[0] >> 4 == 4:
        ihl = (data[0] & 0x0F) * 4
        number = data[9]
        record["proto"] = PROTOCOLS.get(number, str(number))
        record["src"] = socket.inet_ntoa(data[12:16])
        record["dst"] = socket.inet_ntoa(data[16:20])
        if number in (6, 17) and len(data) >= ihl + 4:
            record["sport"], record["dport"] = struct.unpack("!HH", data[ihl:ihl + 4])
    return record


def parse_messages(buf):
    """Yield (msg_type, attrs_dict) for each netlink message in buf."""
    offset = 0
    while offset + 16 <= len(buf):
        length, kind, _flags, _seq, _pid = struct.unpack_from("=IHHII", buf, offset)
        if length < 16 or offset + length > len(buf):
            break
        body = buf[offset + 16: offset + length]
        attrs = {}
        if kind == (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET:
            pos = 4  # skip nfgenmsg
            while pos + 4 <= len(body):
                alen, atype = struct.unpack_from("=HH", body, pos)
                if alen < 4:
                    break
                attrs[atype & 0x7FFF] = body[pos + 4: pos + alen]
                pos += (alen + 3) & ~3
        yield kind, attrs
        offset += (length + 3) & ~3


class TrafficLog:
    def __init__(self, group, path=None, keep=5000):
        self.group = group
        self.path = path
        self.records = collections.deque(maxlen=keep)
        self.lock = threading.Lock()
        self.error = ""
        self.active = False
        self.enrich = None  # optional callable that adds fields (e.g. the user) to a record
        self._seq = 0

    def start(self):
        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
            sock.bind((0, 0))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            self._send(sock, socket.AF_INET, 0, _attr(CFG_CMD, bytes([CMD_PF_BIND])))
            self._send(sock, 0, self.group, _attr(CFG_CMD, bytes([CMD_BIND])))
            self._send(
                sock, 0, self.group,
                _attr(CFG_MODE, struct.pack("!IBB", 128, COPY_PACKET, 0))
                + _attr(CFG_TIMEOUT, struct.pack("!I", 20)),
            )
        except OSError as exc:
            self.error = "traffic logging unavailable: %s" % exc
            return False
        self.active = True
        threading.Thread(target=self._loop, args=(sock,), daemon=True).start()
        return True

    def _send(self, sock, family, group, attrs):
        self._seq += 1
        sock.send(_config(self._seq, family, group, attrs))
        reply = sock.recv(65535)
        if len(reply) >= 20:
            kind = struct.unpack_from("=H", reply, 4)[0]
            code = struct.unpack_from("=i", reply, 16)[0]
            if kind == NLMSG_ERROR and code != 0:
                raise OSError(-code, os.strerror(-code))

    def _loop(self, sock):
        while True:
            try:
                buf = sock.recv(1 << 17)
            except OSError as exc:
                if getattr(exc, "errno", None) == 105:  # ENOBUFS: burst dropped, keep going
                    continue
                self.error = "traffic log reader stopped: %s" % exc
                self.active = False
                return
            for _kind, attrs in parse_messages(buf):
                if attrs:
                    record = decode_packet(attrs)
                    if record:
                        self.add(record)

    def add(self, record):
        if self.enrich:
            try:
                self.enrich(record)
            except Exception:
                pass
        with self.lock:
            self.records.append(record)
            if self.path:
                try:
                    if os.path.exists(self.path) and os.path.getsize(self.path) > 20 * 1024 * 1024:
                        os.replace(self.path, self.path + ".1")
                    fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                    with os.fdopen(fd, "a") as fh:
                        fh.write(json.dumps(record) + "\n")
                except OSError:
                    pass

    def summary(self, top=8):
        """Who and what is busiest in the records held in memory."""
        with self.lock:
            rows = list(self.records)
        tallies = {k: collections.Counter() for k in
                   ("sources", "destinations", "blocked_sources", "services", "rules", "users")}
        allowed = blocked = 0
        for r in rows:
            ok = r.get("action") == "allow"
            allowed += ok
            blocked += not ok
            tallies["sources"][r.get("src", "?")] += 1
            tallies["destinations"][r.get("dst", "?")] += 1
            tallies["rules"][r.get("rule", "?")] += 1
            if not ok:
                tallies["blocked_sources"][r.get("src", "?")] += 1
            if r.get("dport") is not None:
                tallies["services"]["%s/%s" % (r.get("proto", "?"), r["dport"])] += 1
            if r.get("user"):
                tallies["users"][r["user"]] += 1
        out = {k: [{"name": n, "count": c} for n, c in v.most_common(top)] for k, v in tallies.items()}
        out.update(total=len(rows), allowed=allowed, blocked=blocked,
                   since=rows[0].get("time") if rows else None)
        return out

    def query(self, limit=200, text=""):
        text = text.lower().strip()
        with self.lock:
            rows = list(self.records)
        rows.reverse()
        if text:
            rows = [r for r in rows if text in json.dumps(r).lower()]
        return rows[: max(1, min(int(limit), 2000))]
