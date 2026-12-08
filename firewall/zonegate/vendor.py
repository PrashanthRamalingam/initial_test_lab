"""Settings the seller of the product chooses: its name and where updates
come from.  They live in vendor.json next to this file so that rebranding is
a one-line change and never touches the code."""

import json
import os
import re

_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor.json")
_DEFAULT = {"product": "ZoneGate", "update_url": "", "update_keys": []}


def load(path=None):
    data = dict(_DEFAULT)
    try:
        with open(path or _PATH) as fh:
            found = json.load(fh)
        if isinstance(found, dict):
            data.update({k: found[k] for k in _DEFAULT if k in found})
    except (OSError, ValueError):
        pass
    product = str(data["product"]).strip()
    data["product"] = product if re.match(r"^[\w .&+-]{1,40}$", product) else _DEFAULT["product"]
    data["update_url"] = str(data["update_url"] or "").strip()
    keys = data["update_keys"] if isinstance(data["update_keys"], list) else []
    data["update_keys"] = [str(k).strip().lower() for k in keys if re.match(r"^[0-9a-fA-F]{64}$", str(k).strip())]
    return data


def product():
    return load()["product"]
