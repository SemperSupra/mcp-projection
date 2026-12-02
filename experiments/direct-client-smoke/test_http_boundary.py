"""Actual loopback HTTP regression, with no external network or real credentials."""
import contextlib
import http.server
import json
import os
import threading
import unittest
from unittest.mock import patch
import cell

TOKEN = "fixture-test-bearer-only"

@contextlib.contextmanager
def endpoint(*, redirect=None, code=302, sse=False):
    seen = []
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def respond(self):
            seen.append((self.command, self.path, self.headers.get("Authorization")))
            if self.command == "POST":
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if redirect:
                self.send_response(code)
                self.send_header("Location", redirect)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"ok": True}}).encode()
            if sse:
                body = b'data: {"jsonrpc":"2.0","id":6,"result":{}}\n\n' + b"data: " + body + b"\n\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream" if sse else "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Mcp-Session-Id", "fixture-session")
            self.end_headers()
            self.wfile.write(body)
        do_POST = respond
        do_GET = respond
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        t.start()
        try:
            yield "http://127.0.0.1:%s/mcp" % server.server_port, seen
        finally:
            server.shutdown()
            t.join(timeout=3)
            if t.is_alive():
                raise RuntimeError("fixture HTTP thread did not stop")

def invoke(url):
    return cell.invoke({"endpoint": url}, "tools/list", 7, TOKEN, {})

class HTTPBoundary(unittest.TestCase):
    def test_direct_json_and_session(self):
        with endpoint() as (url, seen):
            status, body, session = invoke(url)
            self.assertEqual((status, body["result"]["ok"], session), (200, True, "fixture-session"))
            self.assertEqual(seen, [("POST", "/mcp", "Bearer " + TOKEN)])

    def test_direct_sse(self):
        with endpoint(sse=True) as (url, seen):
            status, body, session = invoke(url)
            self.assertEqual((status, body["id"], session), (200, 7, "fixture-session"))
            self.assertEqual(len(seen), 1)

    def test_redirect_never_forwards_bearer(self):
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code), endpoint() as (trap, forwarded), endpoint(redirect=trap, code=code) as (url, seen):
                status, body, _ = invoke(url)
                self.assertEqual(forwarded, [], "redirect target must receive no request")
                self.assertEqual((status, body), (code, {}))
                self.assertEqual(seen, [("POST", "/mcp", "Bearer " + TOKEN)])

    def test_proxy_never_receives_bearer(self):
        with endpoint() as (trap, proxied), endpoint() as (url, seen):
            proxy = trap.rsplit("/", 1)[0]
            with patch.dict(os.environ, {"http_proxy": proxy, "HTTP_PROXY": proxy,
                                         "no_proxy": "", "NO_PROXY": ""}, clear=True):
                status, _, _ = invoke(url)
            self.assertEqual(proxied, [], "ambient proxy must receive no request")
            self.assertEqual(status, 200)
            self.assertEqual(seen, [("POST", "/mcp", "Bearer " + TOKEN)])

    def test_global_opener_is_not_used(self):
        with endpoint() as (url, seen), patch.object(cell.urllib.request, "urlopen", side_effect=AssertionError("global opener used")):
            self.assertEqual(invoke(url)[0], 200)
            self.assertEqual(len(seen), 1)

    def test_invalid_initial_endpoint_is_rejected(self):
        for url in ("https://127.0.0.1:8080/mcp", "http://192.0.2.1:8080/mcp",
                    "http://127.0.0.1:8080/mcp?token=x", "http://127.0.0.1:8080/mcp#fragment",
                    "http://user@127.0.0.1:8080/mcp", "http://127.0.0.1/mcp"):
            with self.subTest(url=url), patch.object(cell.urllib.request, "build_opener") as op:
                with self.assertRaises(ValueError):
                    invoke(url)
                op.assert_not_called()

if __name__ == "__main__":
    unittest.main(verbosity=2)
