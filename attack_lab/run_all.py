"""Run every attack test and write the coverage table (attack_lab/results.md).

  python attack_lab/run_all.py

Three kinds of tests:
  live      real attacks sent by this script to THIS machine's own loopback addresses
            (127.x.x.x), recorded with dumpcap and checked by detector.py
  recorded  attack_lab/pcaps/*.pcap from make_test_traffic.py (floods needing admin
            rights, and spoofing that must never be done on a shared network)
  dataset   raw traffic of attacked servers from CSE-CIC-IDS2018 (dataset/raw/)
plus normal traffic, to count false alarms.

Nothing here leaves this computer.
"""

import argparse
import csv
import ipaddress
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
LAB = ROOT / "attack_lab"
PY = sys.executable
TARGET, PORT = "127.0.0.1", 8080          # our demo login page
SCAN_HOST = "127.0.0.77"                  # an unused loopback address for scans/floods


def own_machine(host: str) -> None:
    if not ipaddress.ip_address(socket.gethostbyname(host)).is_loopback:
        sys.exit(f"Refusing {host}: live attacks only go to this machine (127.x.x.x).")


def connect(host, port, timeout=0.3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError:
        pass


PORT_SCHEME = ("http", PORT)
TEST_TLS = ssl.create_default_context()      # our own test site uses a self-signed certificate
TEST_TLS.check_hostname, TEST_TLS.verify_mode = False, ssl.CERT_NONE


def request(path, form=None):
    data = urllib.parse.urlencode(form).encode() if form else None
    scheme, port = PORT_SCHEME
    try:
        urllib.request.urlopen(f"{scheme}://{TARGET}:{port}{path}", data=data, timeout=3,
                               context=TEST_TLS if scheme == "https" else None).read()
    except (urllib.error.URLError, OSError):
        pass


# ---------- the live attacks (each takes a few seconds) ----------

def port_scan():
    own_machine(SCAN_HOST)
    with ThreadPoolExecutor(20) as pool:
        list(pool.map(lambda p: connect(SCAN_HOST, p), range(20000, 20200)))


def telnet_sweep():
    hosts = [f"127.0.1.{i}" for i in range(1, 41)]
    for h in hosts:
        own_machine(h)
    with ThreadPoolExecutor(20) as pool:
        list(pool.map(lambda h: connect(h, 23), hosts))


def ping_sweep():
    hosts = [f"127.0.2.{i}" for i in range(1, 31)]
    with ThreadPoolExecutor(15) as pool:
        list(pool.map(lambda h: subprocess.run(["ping", "-c", "1", "-W", "1", h],
                                               capture_output=True), hosts))


def udp_flood():
    own_machine(SCAN_HOST)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(3000):
            s.sendto(b"x" * 256, (SCAN_HOST, 29999))
            time.sleep(0.0005)


def http_flood():
    """HULK-style: many requests with random addresses, a new connection each time."""
    with ThreadPoolExecutor(10) as pool:
        list(pool.map(lambda i: request(f"/?q={i * 7919 % 100000}&r={i}"), range(400)))


def slowloris():
    """Open many connections and keep them busy by sending a header line very slowly."""
    sockets = []
    for _ in range(60):
        try:
            s = socket.create_connection((TARGET, PORT), timeout=2)
            s.send(b"GET /?slow HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            sockets.append(s)
        except OSError:
            pass
    for _ in range(6):
        time.sleep(2)
        for s in sockets:
            try:
                s.send(b"X-a: b\r\n")
            except OSError:
                pass
    for s in sockets:
        s.close()


def web_attacks():
    request("/products?id=1' OR 1=1--".replace(" ", "%20"))
    request("/login", {"user": "admin'--", "password": "x"})
    request("/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
    request("/download?file=../../../../etc/passwd")
    request("/ping?host=8.8.8.8;cat%20/etc/passwd")


def guessing(one_connection: bool):
    cmd = [PY, str(ROOT / "demo/password_guesser.py"), f"http://{TARGET}:{PORT}", "--tries", "150"]
    subprocess.run(cmd + (["--one-connection"] if one_connection else []), capture_output=True)


def normal_use():
    """Ordinary visits and a couple of mistyped passwords: must stay quiet."""
    for path in ["/", "/?page=about", "/?page=contact"]:
        request(path)
        time.sleep(0.5)
    for i in range(3):
        request("/login", {"user": "nurse", "password": f"typo{i}"})
        time.sleep(1)


LIVE = [  # name, function, attack types that count as caught
    ("Normal use (pages + 3 wrong passwords)", normal_use, set()),
    ("Port scan (200 ports)", port_scan, {"Recon"}),
    ("Telnet sweep, Mirai-style (40 hosts)", telnet_sweep, {"Recon", "Botnet"}),
    ("Ping sweep (30 hosts)", ping_sweep, {"Recon"}),
    ("UDP flood (3,000 packets)", udp_flood, {"DoS", "DDoS"}),
    ("HTTP flood, HULK-style (400 requests)", http_flood, {"DoS", "DDoS", "Brute force"}),
    ("Slowloris (60 slow connections)", slowloris, {"DoS"}),
    ("Web attacks: SQLi, XSS, traversal, command", web_attacks, {"Web attack"}),
    ("Password guessing, new connection per try", lambda: guessing(False), {"Brute force"}),
    ("Password guessing, one connection", lambda: guessing(True), {"Brute force"}),
]

RECORDED = {  # file: (description, attack types that count)
    "syn_flood_dos": ("SYN flood, one sender", {"DoS"}),
    "syn_flood_ddos": ("SYN flood, 200 senders (DDoS)", {"DDoS"}),
    "udp_flood": ("UDP flood", {"DoS", "DDoS"}),
    "icmp_flood": ("ICMP (ping) flood", {"DoS", "DDoS"}),
    "ping_sweep": ("Ping sweep (254 hosts)", {"Recon"}),
    "port_scan": ("SYN port scan, nmap-style (1,000 ports)", {"Recon"}),
    "telnet_scan_mirai": ("Mirai-style Telnet scanning (300 hosts)", {"Botnet", "Recon"}),
    "arp_spoof": ("ARP spoofing of the gateway", {"Spoofing"}),
    "dns_spoof": ("DNS spoofing (forged answer)", {"Spoofing"}),
    "sql_injection": ("SQL injection", {"Web attack"}),
    "xss": ("Cross-site scripting (XSS)", {"Web attack"}),
    "path_traversal": ("Path traversal", {"Web attack"}),
    "command_injection": ("Command injection", {"Web attack"}),
    "login_guessing_one_connection": ("Password guessing, one connection", {"Brute force"}),
    "normal_web": ("Normal browsing + logins", set()),
    "lateral_movement": ("Intruder spreading to 15 inside machines (infiltration)", {"Infiltration"}),
    "normal_file_server": ("40 PCs opening the shared drive (normal)", set()),
    "slowloris": ("Slowloris (30 slow web requests)", {"DoS"}),
}

DATASET = {  # raw file: (description, label in the dataset -> counts as caught if flagged)
    "bruteforce_0214": "SSH password guessing (real, CSE-CIC-IDS2018)",
    "dos_0215": "DoS GoldenEye + Slowloris (real, CSE-CIC-IDS2018)",
    "web_0222": "Web brute force, XSS, SQLi (real, CSE-CIC-IDS2018)",
}
LIVE_ONLY_RULES = {  # raw dataset files checked by rules only (the CSV has no labels for them)
    # Brute force here is real: internet machines guessing remote-desktop passwords on this
    # exposed server (50.28.98.37, 5.101.40.x, ...), which the dataset never labelled.
    "infiltration_0228_part2": ("Infiltration victim's traffic (real, CSE-CIC-IDS2018): "
                                "intruder scans 21 inside machines; internet bots guess "
                                "remote-desktop passwords", {"Recon", "Infiltration", "Brute force"}),
}


def run_https() -> list[tuple]:
    """Attacks over HTTPS: the network detector cannot read them, the server log can."""
    log = ROOT / "logs" / "access.log"
    log.unlink(missing_ok=True)
    server = subprocess.Popen([PY, str(ROOT / "demo/login_page.py"), "--host", TARGET,
                               "--port", "8443", "--https"], stdout=subprocess.DEVNULL)
    time.sleep(3)
    global PORT_SCHEME
    PORT_SCHEME = ("https", 8443)
    try:
        normal_use()
        time.sleep(31)
        rows = [("https log", "Normal use over HTTPS", *verdict(log_alerts(log), set()))]
        log.unlink()
        tests = [("SQLi, XSS, traversal, command injection over HTTPS", web_attacks, {"Web attack"}),
                 ("Password guessing over HTTPS",
                  lambda: subprocess.run([PY, str(ROOT / "demo/password_guesser.py"),
                                          f"https://{TARGET}:8443", "--tries", "100"],
                                         capture_output=True), {"Brute force"}),
                 ("Hidden-page scan over HTTPS (60 missing pages)",
                  lambda: [request(f"/backup{i}.zip") for i in range(60)], {"Recon"})]
        for name, attack, expected in tests:
            attack()
            rows.append(("https log", name, *verdict(log_alerts(log), expected)))
            log.unlink()
            time.sleep(31)
    finally:
        PORT_SCHEME = ("http", PORT)
        server.terminate()
    return rows


def log_alerts(log: Path) -> list[dict]:
    subprocess.run([PY, str(ROOT / "log_watcher.py"), str(log)], capture_output=True, check=True)
    with open(ROOT / "alerts" / f"log_{log.stem}.csv") as f:
        return list(csv.DictReader(f))


def detect(pcap: Path) -> list[dict]:
    subprocess.run([PY, str(ROOT / "detector.py"), "file", str(pcap)],
                   capture_output=True, check=True)
    with open(ROOT / "alerts" / f"{pcap.stem}.csv") as f:
        return list(csv.DictReader(f))


def verdict(alerts: list[dict], expected: set) -> tuple[str, str, int]:
    flagged = [a for a in alerts if a["attack_type"] != "Normal"]
    right = [a for a in flagged if a["attack_type"] in expected]
    wrong = len(flagged) - len(right)
    if not expected:
        return ("✅ quiet" if not flagged else f"❌ {len(flagged)} false alarms"), "-", wrong
    if not right:
        return "❌ missed", "-", wrong
    by = sorted({f"{a['found_by']}: {a['attack_type']}" for a in right})
    return "✅ caught", ", ".join(by), wrong


def run_live() -> list[tuple]:
    capture_file = LAB / "pcaps" / "live_lab.pcap"
    server = subprocess.Popen([PY, str(ROOT / "demo/login_page.py"), "--host", TARGET,
                               "--port", str(PORT)], stdout=subprocess.DEVNULL)
    dumpcap = subprocess.Popen(["dumpcap", "-q", "-P", "-i", "lo", "-w", str(capture_file)],
                               stderr=subprocess.DEVNULL)
    time.sleep(2)
    schedule = []
    for name, attack, expected in LIVE:
        start = time.time()
        attack()
        schedule.append((name, start, time.time(), expected))
        print(f"  ran: {name}", flush=True)
        time.sleep(35)  # let windows and alert pauses reset between attacks
    time.sleep(2)
    dumpcap.terminate()
    server.terminate()
    dumpcap.wait()
    alerts = detect(capture_file)
    rows = []
    for name, start, end, expected in schedule:
        mine = [a for a in alerts
                if start - 1 <= time.mktime(time.strptime(a["time"], "%Y-%m-%d %H:%M:%S")) <= end + 6]
        rows.append(("live", name, *verdict(mine, expected)))
    return rows


def run_recorded() -> list[tuple]:
    subprocess.run([PY, str(LAB / "make_test_traffic.py")], capture_output=True, check=True)
    return [("recorded", name, *verdict(detect(LAB / "pcaps" / f"{file}.pcap"), expected))
            for file, (name, expected) in RECORDED.items()]


def run_dataset() -> list[tuple]:
    from match_features import DAY_CSV, KEY, DATASET as CSV_DIR
    import pandas as pd
    rows = []
    for file, name in DATASET.items():
        pcap = ROOT / "dataset" / "raw" / f"{file}.pcap"
        if not pcap.exists():
            continue
        alerts = pd.DataFrame(detect(pcap))
        flows = alerts[alerts["found_by"] != "rule"].copy()
        # Attach the dataset's own label to each flow, matched as in match_features.py.
        from features import flows_from_pcap
        keys = pd.DataFrame([{"Dst Port": f.dport, **f.features()} for f in flows_from_pcap(pcap)])[KEY]
        flows = pd.concat([flows.reset_index(drop=True), keys], axis=1)
        labels = pd.read_csv(CSV_DIR / f"{DAY_CSV[file]}_TrafficForML_CICFlowMeter.csv",
                             usecols=KEY + ["Label"]).drop_duplicates(KEY, keep=False)
        both = flows.drop_duplicates(KEY, keep=False).merge(labels, on=KEY)
        judged = both[both["found_by"] != "-"]
        attack, normal = judged[judged.Label != "Benign"], judged[judged.Label == "Benign"]
        caught = (attack.attack_type != "Normal").mean()
        false = (normal.attack_type != "Normal").mean()
        rows.append(("dataset", name, f"✅ {caught:.1%} of attack flows" if caught > 0.9
                     else f"⚠️ {caught:.1%} of attack flows", "model",
                     f"{false:.1%} of {len(normal):,} normal flows"))
    for file, (name, expected) in LIVE_ONLY_RULES.items():
        pcap = ROOT / "dataset" / "raw" / f"{file}.pcap"
        if pcap.exists():
            rows.append(("dataset", name, *verdict(detect(pcap), expected)))
    return rows


PARTS = {
    "recorded": ("Recorded attacks...", lambda: run_recorded()),
    "dataset": ("Dataset attacks (several minutes)...", lambda: run_dataset()),
    "live": ("Live attacks on this machine (about 7 minutes)...", lambda: run_live()),
    "https": ("Attacks over HTTPS, read from the web server's log (about 2 minutes)...",
              lambda: run_https()),
}


KIND = {"recorded": "recorded", "dataset": "dataset", "live": "live", "https": "https log"}


def previous_rows() -> dict[str, list[tuple]]:
    """Rows of the last results.md, grouped by test kind."""
    found: dict[str, list[tuple]] = {}
    path = LAB / "results.md"
    if not path.exists():
        return found
    for line in path.read_text().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 5 and cells[0] in KIND.values():
            found.setdefault(cells[0], []).append(tuple(cells))
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("parts", nargs="*", choices=[[], *PARTS], metavar="part",
                        help=f"which tests to run (default: all): {', '.join(PARTS)}")
    chosen = parser.parse_args().parts or list(PARTS)
    new = {}
    for part in chosen:
        message, run = PARTS[part]
        print(message, flush=True)
        new[part] = run()
    # A partial run replaces only its own rows; the other parts keep their last results.
    kept = previous_rows()
    rows = [row for part in PARTS
            for row in (new[part] if part in new else kept.get(KIND[part], []))]
    lines = ["| Test | Attack | Result | Caught by | Wrong-type or false alerts |",
             "|---|---|---|---|---|"]
    lines += [f"| {kind} | {name} | {result} | {by} | {wrong} |"
              for kind, name, result, by, wrong in rows]
    table = "\n".join(lines)
    (LAB / "results.md").write_text(table + "\n")
    print("\n" + table)


if __name__ == "__main__":
    main()
