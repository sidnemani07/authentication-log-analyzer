"""Web front end for the Authentication Log Analyzer (used for the hosted demo).

Standard library only, same as the analyzer. Visitors upload a CSV or JSON log,
or run the bundled sample. Uploads are analysed in a temp file that is deleted
right away; nothing is stored.

Run locally:   python src/web_app.py      then open http://127.0.0.1:8000
On Railway:    PORT is set automatically and the server listens on 0.0.0.0.
"""
import json
import os
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from authentication_log_analyzer import LogAnalyzer

ROOT = Path(__file__).resolve().parent.parent
STATIC = Path(__file__).resolve().parent / "static"
SAMPLE = ROOT / "sample-data" / "logins.csv"
MAX_UPLOAD = 1_000_000          # 1 MB is plenty for a demo and limits abuse
ALLOWED_FORMATS = {"csv", "json"}


def analyze_file(path):
    analyzer = LogAnalyzer()
    events, skipped = analyzer.load_events(path)
    findings = analyzer.run_detections(events)
    return {"events": len(events), "skipped": skipped, "findings": findings}


def analyze_bytes(data, fmt):
    if fmt not in ALLOWED_FORMATS:
        raise ValueError("format must be csv or json")
    fd, tmp = tempfile.mkstemp(suffix="." + fmt)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return analyze_file(tmp)
    finally:
        os.unlink(tmp)


class Handler(BaseHTTPRequestHandler):
    server_version = "AuthLogAnalyzer"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
        if self.path == "/healthz":
            return self._send(200, {"ok": True})
        if self.path == "/api/sample":
            return self._send(200, analyze_file(SAMPLE))
        if self.path == "/sample.csv":
            return self._send(200, SAMPLE.read_bytes(), "text/csv; charset=utf-8")
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path, _, query = self.path.partition("?")
        if path != "/api/analyze":
            return self._send(404, {"error": "not found"})
        fmt = dict(p.partition("=")[::2] for p in query.split("&") if p).get("format", "")
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return self._send(400, {"error": "bad length"})
        if n > MAX_UPLOAD:
            return self._send(413, {"error": "file too large (1 MB max)"})
        try:
            return self._send(200, analyze_bytes(self.rfile.read(n), fmt))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as e:
            return self._send(400, {"error": str(e) or "could not read that file"})


def main():
    port = int(os.environ.get("PORT", 8000))
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Auth Log Analyzer web app on http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
