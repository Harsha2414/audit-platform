"""Local preview: serves index.html and /api/scan like Vercel does.
Run:  ALLOW_PRIVATE=1 python3 dev_server.py   then open http://localhost:3000
(ALLOW_PRIVATE=1 lets you scan sites running on localhost while testing.)"""
import os
import sys
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "api"))
from scan import handler as ScanHandler  # noqa: E402


class Dev(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=ROOT, **kw)

    def do_GET(self):
        if self.path.startswith("/api/scan"):
            return ScanHandler.do_GET(self)
        return super().do_GET()

    _send = ScanHandler._send

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "3000"))
    print(f"Clearward preview on http://localhost:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Dev).serve_forever()
