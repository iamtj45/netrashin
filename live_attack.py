"""'Attack me now': build fresh attack traffic at this moment, for the online demo.

Each press makes new packets (a new random attacker address, new ports, today's time) and
saves them as a small capture file. The attack runs for about 75 seconds at real speed, mixed
with ordinary office traffic, so the guard must catch the attack and stay quiet on the rest.
The dashboard runs the real guard on it, packet by packet. Nothing is sent on any network:
the packets only exist in the file.

  python live_attack.py port_scan     # writes one file and prints its path
"""

import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "attack_lab"))
import make_test_traffic as gen  # noqa: E402

from scapy.layers.inet import ICMP, IP, TCP  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

OUT = ROOT / "uploads"
LENGTH = 75.0        # seconds the attack lasts
WORDS = ["admin", "123456", "password", "qwerty", "welcome", "india", "letmein"]
SERVER = gen.SERVER
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<html></html>"


def spread(packets: list, start: float, seconds: float) -> list:
    """Give the packets evenly spaced times from start, over the given seconds."""
    gap = seconds / max(1, len(packets))
    for n, p in enumerate(packets):
        p.time = start + n * gap + random.uniform(0, gap * 0.3)
    return packets


def web(client: str, requests: list[bytes], answers=None, sport=None) -> list:
    return gen.http_session(client, requests, answers=answers,
                            sport=sport or random.randint(40000, 60000))


def port_scan(a):
    out = []
    for port in random.sample(range(1, 10000), 700):
        out += [gen.eth(a, SERVER) / IP(src=a, dst=SERVER) / TCP(sport=40000, dport=port, flags="S"),
                gen.eth(SERVER, a) / IP(src=SERVER, dst=a) / TCP(sport=port, dport=40000, flags="RA")]
    return spread(out, 5, LENGTH - 5)


def login_guessing(a):
    tries = [gen.post("/login", f"user=admin&password={random.choice(WORDS)}{i}") for i in range(70)]
    return spread(web(a, tries), 5, LENGTH - 5)


def web_attack(kind):
    def build(a):
        normal = [gen.get(p) for p in ["/", "/about", "/products?id=7", "/contact", "/news"]]
        tricks = gen.WEB_ATTACKS[kind] * 4
        requests = normal[:3] + [x for pair in zip(tricks, normal * 3) for x in pair]
        answers = [OK] * len(requests)
        return spread(web(a, requests, answers), 5, LENGTH - 5)
    return build


def ddos(a):
    senders = [f"172.16.{i // 250}.{i % 250 + 1}" for i in range(200)]
    flood = [gen.eth(a, SERVER) / IP(src=random.choice(senders), dst=SERVER) /
             TCP(sport=random.randint(1024, 65535), dport=80, flags="S",
                 seq=random.getrandbits(32)) for _ in range(6000)]
    return spread(flood, 10, LENGTH - 10)


def ping_sweep(a):
    pings = [gen.eth(a, f"10.0.0.{i}") / IP(src=a, dst=f"10.0.0.{i}") / ICMP(type=8, id=2, seq=i)
             for i in range(1, 255)]
    return spread(pings, 5, LENGTH - 5)


def telnet_scan(a):
    knocks = [gen.eth(a, f"10.0.{i // 250}.{i % 250 + 1}") /
              IP(src=a, dst=f"10.0.{i // 250}.{i % 250 + 1}") /
              TCP(sport=random.randint(1024, 65535), dport=random.choice([23, 2323]), flags="S")
              for i in range(300)]
    return spread(knocks, 5, LENGTH - 5)


def lateral(a):
    out = []
    for i in range(20):
        hs = gen.handshake(a, f"10.0.1.{i + 10}", random.choice([445, 3389, 22]), 50000 + i)
        start = 5 + i * (LENGTH - 8) / 20
        for k, p in enumerate(hs):
            p.time = start + k * 0.002
        out += hs
    return out


def background() -> list:
    """Ordinary office traffic during the attack: web browsing and the shared drive."""
    out = []
    pages = ["/", "/about", "/search?q=opening+hours", "/products?id=12", "/news?page=2", "/contact"]
    for n, start in enumerate([0, 14, 30, 47, 62]):
        client = f"10.0.0.{21 + n}"
        session = web(client, [gen.get(p) for p in random.sample(pages, 4)], [OK] * 4)
        out += spread(session, start, 9)
    for n in range(12):
        pc = f"10.0.2.{random.randint(10, 60)}"
        hs = gen.handshake(pc, SERVER, 445, 51000 + n)
        start = random.uniform(0, LENGTH)
        for k, p in enumerate(hs):
            p.time = start + k * 0.002
        out += hs
    return out


# key: (name shown to people, how to build it from the attacker's address)
KINDS = {
    "port_scan": ("Port scan", port_scan),
    "login_guessing": ("Password guessing on the login page", login_guessing),
    "sql_injection": ("SQL injection", web_attack("sql_injection")),
    "xss": ("Cross-site scripting (XSS)", web_attack("xss")),
    "syn_flood_ddos": ("Flood from 200 machines (DDoS)", ddos),
    "ping_sweep": ("Ping sweep", ping_sweep),
    "telnet_scan": ("Botnet (Mirai-style Telnet scan)", telnet_scan),
    "lateral_movement": ("Intruder moving inside the network", lateral),
}


def make(kind: str) -> tuple[Path, str]:
    """Fresh packets for this kind of attack. Returns (file, attacker address)."""
    rng = random.SystemRandom()
    random.seed(rng.getrandbits(64))                      # new ports and timing every press
    attacker = f"10.0.0.{rng.randint(100, 250)}"
    gen.MAC[attacker] = "02:00:00:00:%02x:%02x" % (rng.randint(16, 255), rng.randint(0, 255))
    packets = KINDS[kind][1](attacker) + background()
    now = time.time()                                     # it happens now
    for p in packets:
        p.time = now + float(p.time)
    packets.sort(key=lambda p: p.time)
    OUT.mkdir(exist_ok=True)
    path = OUT / f"live_{kind}_{int(now * 1000)}.pcap"
    wrpcap(str(path), packets)
    for old_file in sorted(OUT.glob("live_*.pcap"))[:-20]:     # keep the folder small
        old_file.unlink(missing_ok=True)
    return path, attacker


if __name__ == "__main__":
    print(*make(sys.argv[1] if len(sys.argv) > 1 else "port_scan"))
