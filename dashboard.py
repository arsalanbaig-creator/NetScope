#!/usr/bin/env python3
"""NetScope web dashboard. Runs only on this computer: http://127.0.0.1:8000"""
import json
import secrets
import sys
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import netscope

TOKEN = secrets.token_hex(16)  # stops other websites from submitting the scan form

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>NetScope</title><style>
body{{margin:0;font:15px/1.5 system-ui,sans-serif;background:#f4f6f8;color:#16202a}}
header{{background:#0f2a43;color:#fff;padding:16px 24px}}header a{{color:#fff;text-decoration:none}}
header h1{{margin:0;font-size:22px}}header p{{margin:0;color:#b8cbe0}}
main{{max-width:1000px;margin:24px auto;padding:0 16px}}
section{{background:#fff;border:1px solid #d8dee5;border-radius:8px;padding:20px;margin-bottom:20px;overflow-x:auto}}
h2{{margin:0 0 12px;font-size:17px}}label{{display:block;font-weight:600;margin-bottom:12px}}
input[type=text]{{display:block;width:100%;box-sizing:border-box;padding:8px;margin-top:4px;border:1px solid #9aa7b4;border-radius:6px;font:inherit}}
.check{{font-weight:400}}button{{background:#1463b8;color:#fff;border:0;border-radius:6px;padding:10px 20px;font:inherit;font-weight:600;cursor:pointer}}
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:8px;border-bottom:1px solid #e3e8ee;vertical-align:top}}
.cards{{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:16px}}.card{{border:1px solid #d8dee5;border-radius:8px;padding:10px 18px;min-width:90px}}
.card b{{display:block;font-size:24px}}
.badge{{display:inline-block;border-radius:12px;padding:1px 10px;font-weight:600}}
.High{{background:#fde2e1;color:#8f1d18}}.Medium{{background:#fff0cc;color:#6b4a00}}.Low{{background:#dcf3e3;color:#155b2e}}.None{{background:#e8ecf0;color:#3b4754}}
.error{{background:#fde2e1;color:#8f1d18;border-radius:6px;padding:10px}}code{{word-break:break-all}}
</style></head><body><header><h1><a href="/">NetScope</a></h1><p>Network port and service discovery and analysis</p></header>
<main>{body}</main></body></html>"""


def form(error="", target="127.0.0.1", ports=netscope.DEFAULT_PORTS):
    message = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
    return f"""<section><h2>New scan</h2>{message}
<form method="post" action="/scan">
<input type="hidden" name="token" value="{TOKEN}">
<label>Target IP or host name<input type="text" name="target" value="{escape(target)}" required></label>
<label>Ports<input type="text" name="ports" value="{escape(ports)}" required></label>
<label class="check"><input type="checkbox" name="permission" required> I own this target or have permission to scan it</label>
<label class="check"><input type="checkbox" name="nmap"> Add Nmap version detection (needs Nmap installed)</label>
<button type="submit">Start scan</button> <small>Large ranges can take a few minutes.</small>
</form></section>"""


def history_section():
    rows = "".join(f'<li><a href="/report/{escape(s)}">{escape(s)}</a></li>' for s in netscope.history()[:20])
    return f"<section><h2>Scan history</h2>{f'<ul>{rows}</ul>' if rows else '<p>No scans yet.</p>'}</section>"


def report_section(stem, result):
    cards = [("Open", result["counts"]["open"]), ("Closed", result["counts"]["closed"]),
             ("Filtered", result["counts"]["filtered"])]
    cards += [(f"{level} risk", n) for level, n in result["risk_summary"].items()]
    cards_html = "".join(f'<div class="card"><b>{n}</b>{escape(name)}</div>' for name, n in cards)
    rows = "".join(
        f"<tr><td>{r['port']}</td><td>{escape(r['service'])}<br><small>by {escape(r['detected_by'])}</small></td>"
        f'<td><span class="badge {escape(r["risk"])}">{escape(r["risk"])}</span></td>'
        f"<td><code>{escape(r['banner']) or '-'}</code>"
        + (f"<br><small>nmap: {escape(r['nmap'])}</small>" if r.get("nmap") else "")
        + f"</td><td>{escape(r['reason'])}.<br><b>Fix:</b> {escape(r['fix'])}.</td></tr>"
        for r in result["open_ports"])
    table = (f"<table><thead><tr><th>Port</th><th>Service</th><th>Risk</th><th>Banner</th><th>Analysis</th></tr></thead>"
             f"<tbody>{rows}</tbody></table>") if rows else "<p>No open ports found.</p>"
    notes = "".join(f"<p>{escape(n)}</p>" for n in result["notes"])
    overall = escape(result["overall_risk"])
    return f"""<section><h2>Results for {escape(result['target'])} ({escape(result['ip'])})</h2>
<p>{escape(result['started'])}, {result['ports_scanned']} ports in {result['duration_seconds']} s.
Overall risk: <span class="badge {overall}">{overall}</span></p>
<div class="cards">{cards_html}</div>{notes}{table}
<p><a href="/download/{escape(stem)}.json">Download JSON</a> | <a href="/download/{escape(stem)}.csv">Download CSV</a></p></section>"""


class Handler(BaseHTTPRequestHandler):
    def send(self, body, status=200, content_type="text/html; charset=utf-8", headers=()):
        data = body if isinstance(body, bytes) else PAGE.format(body=body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def local_host(self):
        """Reject DNS-rebinding: a web page cannot fake the Host header."""
        port = self.server.server_address[1]
        if self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return True
        self.send("<p>Forbidden</p>", 403)
        return False

    def do_GET(self):
        if not self.local_host():
            return
        saved = netscope.history()
        if self.path == "/":
            return self.send(form() + history_section())
        if self.path.startswith("/report/") and (stem := self.path[len("/report/"):]) in saved:
            result = json.loads((netscope.REPORTS / f"{stem}.json").read_text(encoding="utf-8"))
            return self.send(report_section(stem, result) + form(target=result["target"]) + history_section())
        if self.path.startswith("/download/"):
            stem, _, kind = self.path[len("/download/"):].rpartition(".")
            file = netscope.REPORTS / f"{stem}.{kind}"
            if stem in saved and kind in ("json", "csv") and file.exists():
                content_type = "application/json" if kind == "json" else "text/csv; charset=utf-8"
                return self.send(file.read_bytes(), content_type=content_type,
                                 headers=[("Content-Disposition", f'attachment; filename="{file.name}"')])
        self.send("<p>Page not found. <a href='/'>Back</a></p>", 404)

    def do_POST(self):
        if not self.local_host():
            return
        length = self.headers.get("Content-Length", "")
        if self.path != "/scan" or not length.isdigit() or int(length) > 10_000:
            return self.send("<p>Bad request</p>", 400)
        data = {k: v[0] for k, v in parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace")).items()}
        if not secrets.compare_digest(data.get("token", "").encode(), TOKEN.encode()):
            return self.send("<p>This form expired. <a href='/'>Reload</a> and try again.</p>", 403)
        target, ports = data.get("target", ""), data.get("ports", "")
        try:
            if "permission" not in data:
                raise ValueError("Confirm that you have permission to scan this target")
            result = netscope.scan(target, netscope.parse_ports(ports), use_nmap="nmap" in data)
            stem = netscope.save(result)
        except (ValueError, OSError) as error:
            return self.send(form(str(error), target, ports) + history_section(), 400)
        self.send(b"", 303, headers=[("Location", f"/report/{stem}")])  # refresh will not rescan


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"NetScope dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
