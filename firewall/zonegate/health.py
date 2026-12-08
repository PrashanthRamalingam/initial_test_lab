"""Read-only facts about the machine for the dashboard."""

import os
import shutil


def _read(path, default=""):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return default


def _number(path):
    try:
        return int(_read(path, "0").split()[0])
    except (ValueError, IndexError):
        return 0


def system_health(cfg, data_dir):
    meminfo = {}
    for line in _read("/proc/meminfo").splitlines():
        key, _, rest = line.partition(":")
        try:
            meminfo[key] = int(rest.split()[0]) * 1024
        except (ValueError, IndexError):
            pass
    total = meminfo.get("MemTotal", 0)
    available = meminfo.get("MemAvailable", 0)
    try:
        disk = shutil.disk_usage(data_dir)
        disk_used, disk_total = disk.used, disk.total
    except OSError:
        disk_used = disk_total = 0
    try:
        load = float(_read("/proc/loadavg", "0").split()[0])
    except (ValueError, IndexError):
        load = 0.0
    try:
        uptime = int(float(_read("/proc/uptime", "0").split()[0]))
    except (ValueError, IndexError):
        uptime = 0
    zone_of = {i: z["name"] for z in cfg["zones"] for i in z["interfaces"]}
    interfaces = []
    for name in sorted(zone_of):
        base = "/sys/class/net/%s" % name
        present = os.path.isdir(base)
        state = _read(base + "/operstate", "missing") if present else "missing"
        if state == "unknown" and _read(base + "/carrier") == "1":
            state = "up"
        interfaces.append({
            "name": name, "zone": zone_of[name], "state": state,
            "rx_bytes": _number(base + "/statistics/rx_bytes") if present else 0,
            "tx_bytes": _number(base + "/statistics/tx_bytes") if present else 0,
        })
    return {
        "uptime": uptime,
        "load": load,
        "cpus": os.cpu_count() or 1,
        "memory_used": max(0, total - available),
        "memory_total": total,
        "disk_used": disk_used,
        "disk_total": disk_total,
        "connections": _number("/proc/sys/net/netfilter/nf_conntrack_count"),
        "connections_max": _number("/proc/sys/net/netfilter/nf_conntrack_max"),
        "interfaces": interfaces,
    }
