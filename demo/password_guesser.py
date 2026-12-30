"""Pretend attacker for the demo (Laptop B): tries many wrong passwords on OUR test page.

  python demo/password_guesser.py http://192.168.1.20:8080 --tries 300

It refuses any address that is not on a private or local network, so it can only be
pointed at our own demo laptops. Only use it on machines you own.
"""

import argparse
import http.client
import ipaddress
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def private_only(url: str) -> None:
    host = urllib.parse.urlsplit(url).hostname or ""
    address = ipaddress.ip_address(socket.gethostbyname(host))
    if not (address.is_private or address.is_loopback):
        sys.exit(f"Refusing {host} ({address}): only our own private demo network is allowed.")


# Our demo page uses a self-signed test certificate, so do not check it.
TEST_TLS = ssl.create_default_context()
TEST_TLS.check_hostname = False
TEST_TLS.verify_mode = ssl.CERT_NONE


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="address of demo/login_page.py, e.g. http://10.0.0.5:8080")
    parser.add_argument("--tries", type=int, default=300)
    parser.add_argument("--delay", type=float, default=0.02, help="seconds between tries")
    parser.add_argument("--one-connection", action="store_true",
                        help="send every try over one connection, like a browser")
    args = parser.parse_args()
    private_only(args.url)

    target = args.url.rstrip("/") + "/login"
    failed = 0
    start = time.time()
    if args.one_connection:
        parts = urllib.parse.urlsplit(args.url)
        if parts.scheme == "https":
            connection = http.client.HTTPSConnection(parts.hostname, parts.port or 443,
                                                     timeout=5, context=TEST_TLS)
        else:
            connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=5)
        for number in range(args.tries):
            form = urllib.parse.urlencode({"user": "admin", "password": f"guess{number:04d}"})
            connection.request("POST", "/login", form, {
                "Content-Type": "application/x-www-form-urlencoded"})
            reply = connection.getresponse()
            reply.read()
            failed += reply.status == 401
            time.sleep(args.delay)
        connection.close()
        print(f"{args.tries} tries on one connection in {time.time() - start:.1f}s, "
              f"{failed} rejected")
        return
    for number in range(args.tries):
        form = urllib.parse.urlencode({"user": "admin", "password": f"guess{number:04d}"})
        try:
            # A new connection for every try, like common password-guessing tools.
            urllib.request.urlopen(target, data=form.encode(), timeout=5, context=TEST_TLS).read()
            print(f"try {number}: logged in?!")
        except urllib.error.HTTPError:
            failed += 1
        time.sleep(args.delay)
    print(f"{args.tries} tries in {time.time() - start:.1f}s, {failed} rejected")


if __name__ == "__main__":
    main()
