"""A small test login page for the demo (Laptop A). Nothing real is protected by it.

  python demo/login_page.py --port 8080
  python demo/login_page.py --port 8443 --https      same page over HTTPS (test certificate)

Like a real web server it writes an access log (logs/access.log, nginx/Apache "combined"
format), which log_watcher.py reads to catch attacks hidden inside HTTPS.

Every login fails unless the password is the demo one, so a password-guessing attack
(demo/password_guesser.py, run from Laptop B) can be watched by detector.py.
"""

import argparse
import ssl
import sys
import subprocess
import time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Staff login</title>
<style>body{font-family:sans-serif;max-width:340px;margin:80px auto}
input,button{display:block;width:100%;margin:8px 0;padding:8px}</style></head><body>
<h2>Staff login (demo)</h2><p>{message}</p>
<form method="post" action="/login"><input name="user" placeholder="Username">
<input name="password" type="password" placeholder="Password"><button>Log in</button>
</form></body></html>"""
class QuietServer(ThreadingHTTPServer):
    """Visitors that hang up early (floods, Slowloris tests) are normal here: no traceback."""

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


DEMO_USER, DEMO_PASSWORD = "admin", "goa-buildathon-27"
LOGS = Path(__file__).resolve().parents[1] / "logs"
PAGES = {"/", "/login"}


class Login(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # lets a browser reuse one connection

    def send_page(self, status: int, message: str) -> None:
        body = PAGE.replace("{message}", message).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in PAGES:
            self.send_page(200, "Please log in.")
        else:
            self.send_page(404, "Page not found.")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(min(length, 4096)).decode(errors="replace"))
        user, password = form.get("user", [""])[0], form.get("password", [""])[0]
        if user == DEMO_USER and password == DEMO_PASSWORD:
            self.send_page(200, "Welcome!")
        else:
            self.send_page(401, "Wrong username or password.")

    def log_request(self, code="-", size="-"):
        """One line per request in the standard "combined" format, like nginx."""
        when = time.strftime("%d/%b/%Y:%H:%M:%S %z")
        agent = self.headers.get("User-Agent", "-") if self.headers else "-"
        with open(LOGS / "access.log", "a") as log:
            log.write(f'{self.client_address[0]} - - [{when}] "{self.requestline}" '
                      f'{int(code) if str(code).isdigit() else 0} {size} "-" "{agent}"\n')

    def log_message(self, *args):
        pass  # keep the terminal quiet


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--https", action="store_true", help="serve over HTTPS")
    args = parser.parse_args()
    LOGS.mkdir(exist_ok=True)
    server = QuietServer((args.host, args.port), Login)
    scheme = "http"
    if args.https:
        cert, key = LOGS / "test_cert.pem", LOGS / "test_key.pem"
        if not cert.exists():  # a self-signed test certificate, for the demo only
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", str(key), "-out", str(cert), "-days", "30",
                            "-subj", "/CN=demo-login"], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    print(f"Test login page on {scheme}://{args.host}:{args.port}  (Ctrl+C to stop)")
    print(f"Access log: {LOGS / 'access.log'}")
    server.serve_forever()
