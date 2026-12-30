"""Phase 2 lock checker: is each secure connection using a quantum-safe lock?

  python lock_checker.py file captures/x.pcap    check a saved .pcap
  python lock_checker.py live --seconds 60       check live traffic (Ctrl+C to stop)

Results are printed and saved to locks/<name>.csv.

How it works: at the start of a TLS or QUIC connection the server says, unencrypted,
which key exchange ("lock") it chose. tshark reads that name; nothing is decrypted
beyond what any observer can see.

  safe     post-quantum key exchange, e.g. X25519MLKEM768
  old      classical key exchange, e.g. x25519, secp256r1, or anything below TLS 1.3
  downgraded  the client offered a quantum-safe lock, but the server picked an old one
              (the server is not ready, or someone in the middle forced it)
  unknown  the server's hello does not name a lock, or names one not in our list

"safe" is about the key exchange (steal now, unlock later). It does not say that the
certificate is quantum-safe. Connections that began before we started watching are not
listed, because their hello was missed.

Only watch networks you own or have written permission to watch.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
import csv
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from watcher import ROOT, default_interface, stamp

LOCKS = ROOT / "locks"

# IANA "TLS Supported Groups" numbers.
SAFE_GROUPS = {
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024", 0x11EE: "curveSM2MLKEM768",
    0x6399: "X25519Kyber768Draft00", 0x639A: "SecP256r1Kyber768Draft00",
}
OLD_GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448",
    0x001F: "brainpoolP256r1tls13", 0x0020: "brainpoolP384r1tls13",
    0x0021: "brainpoolP512r1tls13", 0x0029: "curveSM2",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
}
VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
            0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}

CLIENT_HELLO, SERVER_HELLO, SERVER_KEY_EXCHANGE = "1", "2", "12"

FIELDS = {
    "time": "frame.time_epoch",
    "tcp": "tcp.stream", "udp": "udp.stream",
    "ip_src": "ip.src", "ip_dst": "ip.dst", "ip6_src": "ipv6.src", "ip6_dst": "ipv6.dst",
    "tcp_sport": "tcp.srcport", "tcp_dport": "tcp.dstport",
    "udp_sport": "udp.srcport", "udp_dport": "udp.dstport",
    "types": "tls.handshake.type",
    "sni": "tls.handshake.extensions_server_name",
    "legacy_version": "tls.handshake.version",
    "version": "tls.handshake.extensions.supported_version",
    "cipher": "tls.handshake.ciphersuite",
    "group": "tls.handshake.extensions_key_share_group",
    "offered": "tls.handshake.extensions_supported_group",
    "curve": "tls.handshake.server_named_curve",
}
COLUMNS = ["time", "client_ip", "client_port", "server_ip", "server_port",
           "protocol", "site", "version", "lock", "status"]


def first(value: str) -> str:
    return value.split(",")[0]


def number(value: str) -> int | None:
    value = first(value)
    return int(value, 0) if value else None


def judge_group(group: int) -> tuple[str, str]:
    """Lock number -> (lock name, status)."""
    if group in SAFE_GROUPS:
        return SAFE_GROUPS[group], "safe"
    if group in OLD_GROUPS:
        return OLD_GROUPS[group], "old"
    return f"group 0x{group:04x}", "unknown"


def cipher_names() -> dict[int, str]:
    """Cipher number -> name, taken from tshark's own table."""
    out = subprocess.run(["tshark", "-G", "values"], capture_output=True, text=True,
                         errors="replace").stdout
    names = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and parts[1] == "tls.handshake.ciphersuite":
            names[int(parts[2], 0)] = parts[3]
    return names


class LockChecker:
    """Feed it tshark lines; it returns one result per secure connection."""

    def __init__(self):
        self.ciphers = cipher_names()
        self.sites: dict[tuple, str] = {}     # connection -> site name from client hello
        self.waiting: dict[tuple, dict] = {}  # TLS 1.2: waiting for the curve name
        self.offered_safe: dict[tuple, str] = {}  # connection -> safe lock the client offered

    def feed(self, line: str) -> dict | None:
        values = line.rstrip("\n").split("\t")
        if len(values) != len(FIELDS):
            return None
        f = dict(zip(FIELDS, values))
        types = f["types"].split(",")
        conn = ("tcp", first(f["tcp"])) if f["tcp"] else ("udp", first(f["udp"]))

        if CLIENT_HELLO in types:
            if f["sni"]:
                self.sites[conn] = first(f["sni"])
            offered = [int(g, 0) for g in f["offered"].split(",") if g]
            safe = [SAFE_GROUPS[g] for g in offered if g in SAFE_GROUPS]
            if safe:
                self.offered_safe[conn] = safe[0]
            return None

        if SERVER_HELLO in types:
            version = number(f["version"]) or number(f["legacy_version"])
            group = number(f["group"])
            if version == 0x0304 and group is None and conn not in self.waiting:
                # A retry request, or a resumed session with no new key exchange.
                # The real hello, if one follows, replaces this.
                self.waiting[conn] = self.row(f, conn, version, "not stated", "unknown")
                return None
            if version == 0x0304:
                self.waiting.pop(conn, None)
                if group is None:
                    return self.row(f, conn, version, "not stated", "unknown")
                return self.row(f, conn, version, *judge_group(group))

            # TLS 1.2 and below have no post-quantum key exchange, so always old.
            cipher = self.ciphers.get(number(f["cipher"]), "")
            kind = cipher.removeprefix("TLS_").split("_WITH_")[0] or "unnamed"
            row = self.row(f, conn, version, kind, "old")
            if "ECDHE" not in kind:
                return row
            self.waiting[conn] = row

        if SERVER_KEY_EXCHANGE in types and conn in self.waiting:
            row = self.waiting.pop(conn)
            curve = number(f["curve"])
            if curve is not None:
                row["lock"] = judge_group(curve)[0]
            return row
        return None

    def leftovers(self) -> list[dict]:
        """Connections whose second message never came (e.g. resumed TLS 1.2)."""
        rows = list(self.waiting.values())
        self.waiting.clear()
        return rows

    def row(self, f, conn, version, lock, status) -> dict:
        # The server sends this packet, so its source is the server.
        proto = conn[0]
        offered = self.offered_safe.pop(conn, "")
        if status == "old" and offered:
            status = "downgraded"
            lock = f"{lock} (client offered {offered})"
        return {
            "time": datetime.fromtimestamp(float(f["time"])).strftime("%Y-%m-%d %H:%M:%S"),
            "client_ip": first(f["ip_dst"] or f["ip6_dst"]),
            "client_port": first(f[f"{proto}_dport"]),
            "server_ip": first(f["ip_src"] or f["ip6_src"]),
            "server_port": first(f[f"{proto}_sport"]),
            "protocol": "QUIC" if proto == "udp" else "TCP",
            "site": self.sites.get(conn, ""),
            "version": VERSIONS.get(version, f"0x{version:04x}" if version else "?"),
            "lock": lock,
            "status": status,
        }


def show(row: dict) -> None:
    site = row["site"] or row["server_ip"]
    print(f"{row['time'][11:]}  {row['status'].upper():<10} {row['lock']:<22} "
          f"{row['version']:<8} {row['protocol']:<5} {site}:{row['server_port']}", flush=True)


def tshark_command(source: list[str]) -> list[str]:
    """tshark printing the TLS handshake fields we judge, for a file (-r) or interface (-i)."""
    cmd = ["tshark", *source, "-n", "-l", "-Q",
           "-o", "tcp.reassemble_out_of_order:TRUE",
           "-Y", "tls.handshake.type in {1, 2, 12}", "-T", "fields", "-E", "separator=/t"]
    for field in FIELDS.values():
        cmd += ["-e", field]
    return cmd


def run(source: list[str], csv_path: Path) -> list[dict]:
    """Run tshark on a file or interface, print and save every result."""
    if not shutil.which("tshark"):
        sys.exit("tshark not found. Install it first.")
    LOCKS.mkdir(exist_ok=True)
    checker = LockChecker()
    cmd = tshark_command(source)

    rows = []
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace")
    with open(csv_path, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=COLUMNS)
        writer.writeheader()

        def save(row):
            rows.append(row)
            writer.writerow(row)
            file.flush()
            show(row)

        print(f"{'time':<8}  {'status':<8} {'lock':<22} {'version':<8} {'type':<5} site")
        try:
            for line in proc.stdout:
                row = checker.feed(line)
                if row:
                    save(row)
        except KeyboardInterrupt:
            proc.terminate()
        for row in checker.leftovers():
            save(row)
    code = proc.wait()

    count = Counter(r["status"] for r in rows)
    print(f"\n{len(rows)} secure connections: {count['safe']} safe, {count['old']} old, "
          f"{count['downgraded']} downgraded, {count['unknown']} unknown\nSaved to {csv_path}")
    if code > 0:
        sys.exit(f"tshark stopped with error {code}; results may be incomplete.")
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("file", help="check a saved .pcap")
    f.add_argument("pcap", type=Path)
    l = sub.add_parser("live", help="check live traffic")
    l.add_argument("-i", "--interface")
    l.add_argument("-s", "--seconds", type=int, default=0,
                   help="stop after N seconds (0 = until Ctrl+C)")
    args = p.parse_args()

    if args.cmd == "file":
        if not args.pcap.exists():
            sys.exit(f"No such file: {args.pcap}")
        run(["-r", str(args.pcap)], LOCKS / f"{args.pcap.stem}.csv")
    else:
        iface = args.interface or default_interface()
        print(f"Checking locks on {iface} (Ctrl+C to stop)")
        source = ["-i", iface, "-f", "tcp or udp"]
        if args.seconds:
            source += ["-a", f"duration:{args.seconds}"]
        run(source, LOCKS / f"{stamp()}.csv")


if __name__ == "__main__":
    main()
