"""Intentionally vulnerable demo web shop (LOCALHOST ONLY) used as a safe scan target.

mode="vulnerable": unescaped reflection, SQL string building with verbose errors,
                   exposed backup/admin paths, version banner, weak cookie, no headers.
mode="hardened"  : the same app after remediation.
"""
import html
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, price REAL)")
_db.executemany("INSERT INTO items VALUES (?,?,?)",
                [(1, "Notebook", 3.5), (2, "Pen set", 4.0), (3, "Backpack", 25.0)])


def make_handler(mode):
    hardened = mode == "hardened"

    class Handler(BaseHTTPRequestHandler):
        def version_string(self):
            return "webserver" if hardened else "DemoShop/1.0.3 (Python)"

        def log_message(self, *a):  # keep terminal clean; evidence is logged by the scanner
            pass

        def _send(self, code, body, ctype="text/html"):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            if hardened:
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if u.path == "/":
                self.send_response(200)
                cookie = "session=abc123"
                if hardened:
                    cookie += "; HttpOnly; SameSite=Strict"
                self.send_header("Set-Cookie", cookie)
                body = b"<h1>DemoShop</h1><a href='/search?q=pen'>Search</a>"
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                if hardened:
                    for k, v in (("Content-Security-Policy", "default-src 'self'"),
                                 ("X-Frame-Options", "DENY"),
                                 ("X-Content-Type-Options", "nosniff"),
                                 ("Referrer-Policy", "no-referrer")):
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
            elif u.path == "/search":
                term = q.get("q", [""])[0]
                shown = html.escape(term) if hardened else term
                self._send(200, f"<p>Results for: {shown}</p>")
            elif u.path == "/item":
                raw = q.get("id", ["1"])[0]
                try:
                    if hardened:
                        if not raw.isdigit():
                            return self._send(400, "Invalid id")
                        row = _db.execute("SELECT name, price FROM items WHERE id=?", (int(raw),)).fetchone()
                    else:
                        row = _db.execute(f"SELECT name, price FROM items WHERE id={raw}").fetchone()
                    self._send(200, f"<p>{row}</p>")
                except sqlite3.Error as exc:
                    self._send(500, f"Database error: {exc}")
            elif u.path in ("/backup.zip", "/admin", "/config.bak"):
                if hardened:
                    self._send(404, "Not found")
                else:
                    self._send(200, "PK-fake-backup-content" if u.path != "/admin" else "<h1>Admin panel (no login!)</h1>")
            else:
                self._send(404, "Not found")

    return Handler


def start(mode="vulnerable", port=8081):
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(mode))
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


if __name__ == "__main__":
    import sys
    m = sys.argv[1] if len(sys.argv) > 1 else "vulnerable"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 8081
    print(f"DemoShop ({m}) on http://127.0.0.1:{p}  - Ctrl+C to stop")
    s = ThreadingHTTPServer(("127.0.0.1", p), make_handler(m))
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        pass
