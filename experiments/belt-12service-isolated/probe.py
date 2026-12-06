#!/usr/bin/env python3
"""Verify direct hidden upstreams are unreachable from host, then run dynamic belt switching probe."""
import argparse
import json
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "belt-12service-switching"))
import probe as switching_probe


def host_port_refused(port):
    with socket.socket() as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", port)) != 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ns = ap.parse_args()

    refused = [port for port in range(39301, 39313) if host_port_refused(port)]
    if len(refused) != 12:
        raise AssertionError(f"expected all 12 hidden upstream ports refused on host, got {len(refused)}")

    sys.argv = ["probe.py", "--out", ns.out]
    switching_probe.main()
    data = json.loads(Path(ns.out).read_text())
    data["checks"].append({"name": "direct_hidden_12_upstreams_refused_on_host", "pass": True, "detail": {"ports": refused}})
    Path(ns.out).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
