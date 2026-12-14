#!/usr/bin/env python3
"""One-request unauthenticated intent-ingest screen; no gateway or upstream effect."""
import hashlib
import importlib.util
import json
import pathlib
import sys
import tempfile
import threading
import urllib.request

SOURCE_REV = "e8d35cd15a60e7e3db2533205160cb2de7fafec3"
SOURCE_PATH = "experiments/g2-extauthz-durable-intent/run.py"

def main():
    source = pathlib.Path("candidate") / SOURCE_PATH
    source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    spec = importlib.util.spec_from_file_location("pinned_g2_authorizer", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    request = {
        "jsonrpc": "2.0",
        "id": "synthetic-unauthenticated-ingest-screen",
        "method": "tools/call",
        "params": {"name": "research.admin", "arguments": {"synthetic": True}},
    }
    receipt = {
        "schema": "toolbelt-g2-unauthenticated-intent-ingest/v1",
        "source_revision": SOURCE_REV, "source_path": SOURCE_PATH,
        "source_sha256": source_hash, "g2_full_acceptance": False,
        "upstream_effect_exercised": False,
        "production_network_exposure_proven": False,
        "request_has_authorization_header": False, "result": "NOT_QUALIFIED",
        "pass": False,
    }
    server = None
    try:
        with tempfile.TemporaryDirectory(prefix="tb-g2-unauth-ingest-") as tmp:
            db_path = pathlib.Path(tmp) / "intents.sqlite"
            with module.db_open(db_path) as db:
                db.execute("""CREATE TABLE intents (
                    request_sha256 TEXT PRIMARY KEY NOT NULL,
                    tool_sha256 TEXT NOT NULL,
                    admitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""")
            server = module.authorizer("127.0.0.1", db_path)
            original_handler = server.RequestHandlerClass
            class CapturingHandler(original_handler):
                def do_POST(self):
                    receipt["authorization_header_received"] = self.headers.get("Authorization") is not None
                    super().do_POST()
            server.RequestHandlerClass = CapturingHandler
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = "http://127.0.0.1:%d/admit" % server.server_address[1]
                body = module.canonical(request)
                req = urllib.request.Request(
                    url, data=body, headers={"Content-Type": "application/json"}, method="POST"
                )
                with urllib.request.urlopen(req, timeout=5) as response:
                    status = response.status
                with module.db_open(db_path) as db:
                    rows = db.execute(
                        "SELECT request_sha256,tool_sha256,admitted_at FROM intents"
                    ).fetchall()
                    columns = [row[1] for row in db.execute("PRAGMA table_info(intents)")]
                request_hash = module.sha(module.canonical(request))
                tool_hash = module.sha(request["params"]["name"].encode())
                receipt.update({
                    "http_status": status, "intent_rows": len(rows),
                    "stored_request_sha256": rows[0][0] if len(rows) == 1 else None,
                    "expected_request_sha256": request_hash,
                    "stored_tool_sha256": rows[0][1] if len(rows) == 1 else None,
                    "expected_tool_sha256": tool_hash, "schema_columns": columns,
                    "stored_timestamp_present": bool(rows and rows[0][2]),
                    "identity_fields_present": bool(
                        {"caller_identity", "gateway_identity", "principal_id", "signature"} & set(columns)
                    ),
                })
                passed = (
                    status == 204 and len(rows) == 1
                    and rows[0][0] == request_hash and rows[0][1] == tool_hash
                    and columns == ["request_sha256", "tool_sha256", "admitted_at"]
                    and bool(rows[0][2])
                    and receipt.get("authorization_header_received") is False
                )
                receipt["result"] = (
                    "UNAUTHENTICATED_INTENT_INGESTION_REPRODUCED" if passed else "NOT_QUALIFIED"
                )
                receipt["pass"] = passed
            finally:
                server.shutdown()
                thread.join(timeout=3)
                server.server_close()
    except Exception as exc:
        receipt["failure_class"] = type(exc).__name__
        receipt["result"] = "NOT_QUALIFIED"
    out = pathlib.Path("out")
    out.mkdir(exist_ok=True)
    (out / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt.get("pass") else 1

if __name__ == "__main__":
    sys.exit(main())
