"""Run with:  python -m unittest -v"""
import csv
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import dashboard
import demo_lab
import netscope


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class NetScopeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        original = netscope.REPORTS
        netscope.REPORTS = Path(folder.name)
        self.addCleanup(setattr, netscope, "REPORTS", original)

    def serve(self, banners):
        servers = demo_lab.start({free_port(): b for b in banners})
        for server in servers:
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        return [s.server_address[1] for s in servers]

    def test_parse_ports(self):
        self.assertEqual(netscope.parse_ports("80, 22,20-22"), [20, 21, 22, 80])
        for bad in ("", "0", "65536", "90-80", "abc", "22,", "-5"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                netscope.parse_ports(bad)

    def test_banner_beats_port_number(self):
        self.assertEqual(netscope.identify(80, "SSH-2.0-x"), ("ssh", "banner"))
        self.assertEqual(netscope.identify(80, "HTTP/1.1 400 Bad Request\r\n\r\nsent to HTTPS port"), ("https", "banner"))
        self.assertEqual(netscope.identify(3306, ""), ("mysql", "port number"))
        self.assertEqual(netscope.identify(5, ""), ("unknown", "none"))

    def test_scan_open_closed_and_risk(self):
        ports = self.serve(list(demo_lab.SERVICES.values()))
        closed = free_port()
        result = netscope.scan("127.0.0.1", ports + [closed], timeout=3)
        self.assertEqual(result["counts"], {"open": 4, "closed": 1, "filtered": 0})
        self.assertEqual([r["service"] for r in result["open_ports"]], ["ftp", "ssh", "telnet", "http"])
        self.assertIn("Server: DemoHTTP", result["open_ports"][3]["banner"])
        self.assertEqual(result["risk_summary"], {"High": 2, "Medium": 1, "Low": 1})
        self.assertEqual(result["overall_risk"], "High")

    def test_empty_target_is_rejected(self):
        with self.assertRaises(ValueError):
            netscope.scan("  ", [80])

    def test_hostile_banner_is_made_safe(self):
        [port] = self.serve([b"=1+1\x1b[31m<script>x</script>\r\n"])
        result = netscope.scan("127.0.0.1", [port])
        self.assertNotIn("\x1b", result["open_ports"][0]["banner"])
        stem = netscope.save(result)
        with open(netscope.REPORTS / f"{stem}.csv", newline="", encoding="utf-8") as handle:
            self.assertTrue(next(csv.DictReader(handle))["banner"].startswith("'="))
        html = dashboard.report_section(stem, result)
        self.assertNotIn("<script>", html)

    def test_dashboard_scan_and_protections(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        dashboard.Handler.log_message = lambda *args: None
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)

        def status(path, form=None, headers={}):
            body = urllib.parse.urlencode(form).encode() if form else None
            try:
                with opener.open(urllib.request.Request(base + path, body, headers)) as reply:
                    return reply.status, reply.headers, reply.read().decode()
            except urllib.error.HTTPError as error:
                with error:
                    return error.code, error.headers, error.read().decode()

        good = {"token": dashboard.TOKEN, "target": "127.0.0.1", "ports": str(free_port()), "permission": "on"}
        self.assertEqual(status("/")[0], 200)
        self.assertEqual(status("/", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(status("/scan", {**good, "token": "wrong"})[0], 403)
        self.assertEqual(status("/scan", {k: v for k, v in good.items() if k != "permission"})[0], 400)
        self.assertEqual(status("/scan", {**good, "ports": "99999"})[0], 400)
        self.assertEqual(netscope.history(), [])

        code, headers, _ = status("/scan", good)
        self.assertEqual(code, 303)
        stem = headers["Location"].rsplit("/", 1)[1]
        self.assertIn("No open ports found", status(f"/report/{stem}")[2])
        self.assertEqual(status(f"/download/{stem}.csv")[0], 200)
        self.assertEqual(status("/download/../netscope.py")[0], 404)


if __name__ == "__main__":
    unittest.main()
