import importlib.util
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "companion", Path(__file__).resolve().parents[1] / "network_companion" / "companion.py"
)
nc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nc)

def target(**overrides):
    row = dict(name="Test", layer="local", kind="tcp", host="127.0.0.1", port=12345)
    row.update(overrides)
    return nc.validate({"targets": [row]})[2][0]

class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(401 if self.path == "/protected" else 200)
        self.end_headers()

    def log_message(self, *_):
        pass

class TestCompanion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_empty_and_limits(self):
        self.assertEqual(nc.validate({}), (60, 5, []))
        for options in ({"interval": 5}, {"timeout": 99}, {"targets": [target()] * 25},
                        {"targets": [target()] * 2}):
            with self.assertRaises(ValueError):
                nc.validate(options)

    def test_input_validation(self):
        for values in ({"host":"https://example.com"}, {"host":"user:password@example.com"},
                       {"host":"a\r\nb"}, {"host":"a..b"}, {"port":65536}, {"port":0},
                       {"path":"/?secret=1"}, {"path":"/\r\nHeader: x"}, {"path":"//other"},
                       {"layer":"arbitrary"}, {"kind":"udp"}, {"expected_status":600}):
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    target(**values)

    def test_dns(self):
        row = target(kind="dns", host="localhost")
        self.assertTrue(nc.run_check(row, 2)["ok"])

    def test_dns_failure(self):
        with patch.object(nc.socket, "getaddrinfo", side_effect=socket.gaierror()):
            result = nc.probe(target(kind="dns", host="bad.invalid"), 1)
            self.assertEqual((result["ok"], result["phase"]), (False, "dns"))

    def test_tcp_success_and_refusal(self):
        result = nc.run_check(target(port=self.server.server_port), 2)
        self.assertEqual((result["ok"], result["phase"]), (True,"connect"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))  # bound but not listening
            result = nc.run_check(target(port=sock.getsockname()[1]), 2)
            self.assertEqual((result["ok"], result["phase"]), (False,"connect"))

    def test_http_status(self):
        port = self.server.server_port
        self.assertTrue(nc.run_check(target(kind="http", port=port), 2)["ok"])
        bad = nc.run_check(target(kind="http", port=port, path="/protected"), 2)
        self.assertEqual((bad["ok"], bad["status"], bad["phase"]), (False,401,"http"))
        self.assertTrue(nc.run_check(target(kind="http", port=port, path="/protected", expected_status=401), 2)["ok"])

    def test_slow_endpoint_respects_deadline(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            start = time.monotonic()
            result = nc.run_check(target(kind="http", port=listener.getsockname()[1]), 1)
            self.assertEqual((result["ok"], result["phase"]), (False,"http"))
            self.assertLess(time.monotonic() - start, 3)

    def test_tls_failure_stage(self):
        result = nc.run_check(target(kind="https", port=self.server.server_port), 2)
        self.assertFalse(result["ok"])
        self.assertEqual(result["phase"], "tls")

    def test_render_and_heuristics(self):
        row = {**target(name="<script>bad</script>"), "ok":False,"phase":"connect",
               "elapsed_ms":3,"detail":"Connection refused"}
        self.assertIn("All local checks failed", nc.diagnosis([row]))
        self.assertIn("TLS check failed", nc.diagnosis([{**row, "layer":"service", "phase":"tls"}]))
        data = dict(checked=None, interval=60, rows=[row], events=[], diagnosis=nc.diagnosis([row]))
        page = nc.render(data)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>bad</script>", page)

    def test_monitor_transitions(self):
        monitor = nc.Monitor(60, 2, [target(port=self.server.server_port)])
        monitor.once()
        monitor.once()
        self.assertEqual(len(monitor.events), 1)
        self.assertTrue(monitor.snapshot()["rows"][0]["ok"])

    def test_ingress_and_status(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), nc.Handler)
        server.monitor = nc.Monitor(60, 1, [])
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        url = f"http://127.0.0.1:{server.server_port}"
        try:
            self.assertEqual(urllib.request.urlopen(url+"/health").read(), b"ok")
            with self.assertRaises(urllib.error.HTTPError) as denied:
                urllib.request.urlopen(url+"/")
            self.assertEqual(denied.exception.code, 403)
            with patch.object(nc, "SUPERVISOR", "127.0.0.1"):
                with urllib.request.urlopen(url+"/") as response:
                    self.assertIn(b"Network Companion", response.read())
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
                with urllib.request.urlopen(url+"/api/status") as response:
                    self.assertEqual(json.load(response)["rows"], [])
        finally:
            server.shutdown()
            server.server_close()

if __name__ == "__main__":
    unittest.main()
