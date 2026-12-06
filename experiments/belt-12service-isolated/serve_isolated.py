#!/usr/bin/env python3
"""Run 12-service fixture inside an isolated container network (0.0.0.0, no host ports)."""
import argparse
import http.server
from pathlib import Path
import signal
import sys
import threading
import time

_EXP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EXP / "effect-owner-reconcile"))
sys.path.insert(0, str(_EXP / "belt-12service-doe"))
from reconciler import EffectReceiver
from fixture_12 import make_handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--owner-digest", required=True)
    ns = ap.parse_args()

    rx = EffectReceiver(Path(ns.work_dir) / "receiver.json", ns.owner_digest)
    lock = threading.Lock()
    stop_event = threading.Event()
    servers = []
    for idx in range(1, 13):
        srv = http.server.ThreadingHTTPServer(("0.0.0.0", 39300 + idx), make_handler(f"svc{idx:02d}", rx, lock))
        srv.daemon_threads = True
        srv.timeout = 0.2
        servers.append(srv)

    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    for srv in servers:
        threading.Thread(target=lambda s=srv: [s.handle_request() for _ in iter(stop_event.is_set, True)], daemon=True).start()
    try:
        while not stop_event.is_set():
            time.sleep(0.2)
    finally:
        for srv in servers:
            srv.server_close()


if __name__ == "__main__":
    main()
