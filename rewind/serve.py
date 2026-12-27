"""Show the dashboard and read your own logs. Listens on this computer only and keeps nothing."""
from __future__ import annotations
import base64, ipaddress, json, tempfile, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .bring import BadLog, prepare
from .dashboard import cases_of

PAGE = Path(__file__).parent.parent / "site/index.html"
MAX_BODY = 280_000_000                      # about 200 MB of logs


def analyse_upload(body: bytes) -> dict:
    try:
        d = json.loads(body)
        files = [(str(f["name"])[:120], base64.b64decode(f["data"], validate=True)) for f in d["files"]]
        typed = [t for t in str(d.get("trusted", "")).replace(",", " ").split()]
    except (ValueError, KeyError, TypeError) as e:
        raise BadLog("The upload was not understood") from e
    for t in typed:
        try:
            ipaddress.ip_address(t)
        except ValueError:
            raise BadLog(f"{t[:60]} is not an IP address") from None
    with tempfile.TemporaryDirectory(prefix="rewind-") as t:
        lines = prepare(files, t, typed)
        try:
            cases, rest = cases_of(t, "Your logs")
        except (KeyError, TypeError, AttributeError) as e:
            raise BadLog("The inventory file has something missing or in the wrong place") from e
    if not rest["lines"]:
        raise BadLog("No line in these files could be read")
    return dict(cases=cases, found=lines, **rest)


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, kind, data: bytes):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, "application/json", json.dumps(obj).encode())

    def _ours(self):
        """Only pages served from here may talk to us, so a website you visit can't."""
        port = self.server.server_address[1]
        good = {f"127.0.0.1:{port}", f"localhost:{port}"}
        origin = self.headers.get("Origin")
        return self.headers.get("Host") in good and (origin is None or origin in {"http://" + g for g in good})

    def do_GET(self):
        if not self._ours():
            return self._json(403, dict(error="Not allowed"))
        if self.path.split("?")[0] not in ("/", "/index.html"):
            return self._json(404, dict(error="Not found"))
        self._send(200, "text/html; charset=utf-8", PAGE.read_bytes())

    def do_POST(self):
        self.close_connection = True
        if not self._ours() or self.headers.get("Content-Type") != "application/json":
            return self._json(403, dict(error="Not allowed"))
        if self.path != "/analyse":
            return self._json(404, dict(error="Not found"))
        size = self.headers.get("Content-Length", "")
        if not size.isdigit() or int(size) > MAX_BODY:
            return self._json(413, dict(error="These files are too big. The limit is about 200 MB"))
        try:
            self._json(200, analyse_upload(self.rfile.read(int(size))))
        except BadLog as e:
            self._json(400, dict(error=str(e)))

    def log_message(self, *a):
        pass


def serve(port=4180, open_browser=True):
    if not PAGE.exists():
        print("Run  python run.py  first")
        return 2
    try:
        s = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError:
        print(f"Port {port} is busy. Try  python -m rewind serve --port {port + 1}")
        return 2
    url = f"http://127.0.0.1:{port}"
    print(f"Rewind is running at {url}\nClose this window to stop it.")
    if open_browser:
        webbrowser.open(url)
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
