"""Write recorded test traffic for attacks we cannot or should not run live.

  python attack_lab/make_test_traffic.py

Packets are built and saved to attack_lab/pcaps/*.pcap. Nothing is sent on any network.
Used for: floods that need admin rights, and spoofing that would disturb other people on
a shared network. All addresses are private test addresses (10.0.0.x).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import random

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

OUT = Path(__file__).resolve().parent / "pcaps"
SERVER, ATTACKER, GATEWAY, CLIENT = "10.0.0.5", "10.0.0.66", "10.0.0.1", "10.0.0.20"
MAC = {SERVER: "02:00:00:00:00:05", ATTACKER: "02:00:00:00:00:66",
       GATEWAY: "02:00:00:00:00:01", CLIENT: "02:00:00:00:00:20"}
START = 1_766_000_000.0
random.seed(7)


def eth(src, dst):
    return Ether(src=MAC.get(src, "02:00:00:00:00:99"), dst=MAC.get(dst, "02:00:00:00:00:98"))


def stamp(packets, start=START, gap=0.001, jitter=0.0):
    t = start
    for p in packets:
        p.time = t
        t += gap + random.uniform(0, jitter)
    return packets


def syn_flood(sources: int, count: int, seconds: float):
    senders = [f"172.16.{i // 250}.{i % 250 + 1}" for i in range(sources)] if sources > 1 else [ATTACKER]
    packets = [eth(ATTACKER, SERVER) / IP(src=random.choice(senders), dst=SERVER) /
               TCP(sport=random.randint(1024, 65535), dport=80, flags="S",
                   seq=random.getrandbits(32)) for _ in range(count)]
    return stamp(packets, gap=seconds / count)


def udp_flood():
    packets = [eth(ATTACKER, SERVER) / IP(src=ATTACKER, dst=SERVER) /
               UDP(sport=random.randint(1024, 65535), dport=9999) / (b"x" * 512)
               for _ in range(5000)]
    return stamp(packets, gap=3 / 5000)


def icmp_flood():
    packets = [eth(ATTACKER, SERVER) / IP(src=ATTACKER, dst=SERVER) / ICMP(type=8, id=1, seq=i) /
               (b"x" * 56) for i in range(1500)]
    return stamp(packets, gap=3 / 1500)


def ping_sweep():
    packets = [eth(ATTACKER, f"10.0.0.{i}") / IP(src=ATTACKER, dst=f"10.0.0.{i}") /
               ICMP(type=8, id=2, seq=i) for i in range(1, 255)]
    return stamp(packets, gap=0.01)


def port_scan():
    """nmap-style SYN scan: closed ports answer with RST."""
    packets = []
    for port in random.sample(range(1, 10000), 1000):
        packets.append(eth(ATTACKER, SERVER) / IP(src=ATTACKER, dst=SERVER) /
                       TCP(sport=40000, dport=port, flags="S"))
        packets.append(eth(SERVER, ATTACKER) / IP(src=SERVER, dst=ATTACKER) /
                       TCP(sport=port, dport=40000, flags="RA"))
    return stamp(packets, gap=0.001)


def telnet_scan():
    """Mirai-style: an infected device tries Telnet on many machines."""
    packets = [eth(ATTACKER, f"10.0.{i // 250}.{i % 250 + 1}") /
               IP(src=ATTACKER, dst=f"10.0.{i // 250}.{i % 250 + 1}") /
               TCP(sport=random.randint(1024, 65535), dport=random.choice([23, 2323]), flags="S")
               for i in range(300)]
    return stamp(packets, gap=0.02)


def handshake(src, dst, dport, sport):
    """A connection that succeeds: the other machine answers."""
    return [eth(src, dst) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S"),
            eth(dst, src) / IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA"),
            eth(src, dst) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A")]


def lateral_movement():
    """An infected office PC logs in to other inside machines one after another."""
    packets = []
    for i in range(15):
        packets += handshake(CLIENT, f"10.0.1.{i + 10}", random.choice([445, 3389, 22]),
                             50000 + i)
    return stamp(packets, gap=0.9)


def normal_file_server():
    """40 office PCs open the shared drive on one file server: must NOT alert."""
    packets = []
    for i in range(40):
        packets += handshake(f"10.0.2.{i + 10}", SERVER, 445, 51000 + i)
    return stamp(packets, gap=0.3)


def arp_spoof():
    """The gateway's address is first answered by the real gateway, then by the attacker."""
    real = [eth(GATEWAY, CLIENT) / ARP(op=2, hwsrc=MAC[GATEWAY], psrc=GATEWAY,
                                       hwdst=MAC[CLIENT], pdst=CLIENT)]
    fake = [Ether(src=MAC[ATTACKER], dst=MAC[CLIENT]) /
            ARP(op=2, hwsrc=MAC[ATTACKER], psrc=GATEWAY, hwdst=MAC[CLIENT], pdst=CLIENT)
            for _ in range(10)]
    return stamp(real + fake, gap=1.0)


def dns_spoof():
    """A real answer and a forged one race for the same question."""
    query = eth(CLIENT, GATEWAY) / IP(src=CLIENT, dst=GATEWAY) / UDP(sport=5353, dport=53) / \
        DNS(id=4242, rd=1, qd=DNSQR(qname="bank.example.in"))
    forged = eth(ATTACKER, CLIENT) / IP(src=GATEWAY, dst=CLIENT) / UDP(sport=53, dport=5353) / \
        DNS(id=4242, qr=1, aa=1, qd=DNSQR(qname="bank.example.in"),
            an=DNSRR(rrname="bank.example.in", rdata="10.0.0.66"))
    real = eth(GATEWAY, CLIENT) / IP(src=GATEWAY, dst=CLIENT) / UDP(sport=53, dport=5353) / \
        DNS(id=4242, qr=1, rd=1, ra=1, qd=DNSQR(qname="bank.example.in"),
            an=DNSRR(rrname="bank.example.in", rdata="93.184.216.34"))
    return stamp([query, forged, real], gap=0.005)


def http_session(client, requests: list[bytes], port=80, start=START, sport=50000, answers=None):
    """A full TCP connection carrying the given HTTP requests, each answered by the server."""
    c, s = 1000, 5000
    out = [eth(client, SERVER) / IP(src=client, dst=SERVER) / TCP(sport=sport, dport=port, flags="S", seq=c),
           eth(SERVER, client) / IP(src=SERVER, dst=client) / TCP(sport=port, dport=sport, flags="SA", seq=s, ack=c + 1),
           eth(client, SERVER) / IP(src=client, dst=SERVER) / TCP(sport=sport, dport=port, flags="A", seq=c + 1, ack=s + 1)]
    c, s = c + 1, s + 1
    answer = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 20\r\n\r\nWrong username/pass."
    for n, request in enumerate(requests):
        if answers:
            answer = answers[n]
        out.append(eth(client, SERVER) / IP(src=client, dst=SERVER) /
                   TCP(sport=sport, dport=port, flags="PA", seq=c, ack=s) / request)
        c += len(request)
        out.append(eth(SERVER, client) / IP(src=SERVER, dst=client) /
                   TCP(sport=port, dport=sport, flags="PA", seq=s, ack=c) / answer)
        s += len(answer)
    out += [eth(client, SERVER) / IP(src=client, dst=SERVER) / TCP(sport=sport, dport=port, flags="FA", seq=c, ack=s),
            eth(SERVER, client) / IP(src=SERVER, dst=client) / TCP(sport=port, dport=sport, flags="FA", seq=s, ack=c + 1),
            eth(client, SERVER) / IP(src=client, dst=SERVER) / TCP(sport=sport, dport=port, flags="A", seq=c + 1, ack=s + 1)]
    return stamp(out, start=start, gap=0.02)


def get(path: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: {SERVER}\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode()


def post(path: str, form: str) -> bytes:
    return (f"POST {path} HTTP/1.1\r\nHost: {SERVER}\r\nContent-Type: "
            f"application/x-www-form-urlencoded\r\nContent-Length: {len(form)}\r\n\r\n{form}").encode()


WEB_ATTACKS = {
    "sql_injection": [get("/products?id=1%27%20OR%201%3D1--"),
                      post("/login", "user=admin%27--&password=x"),
                      get("/search?q=x%27%20UNION%20SELECT%20username,password%20FROM%20users--")],
    "xss": [get("/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E"),
            post("/comment", "text=<img src=x onerror=alert(1)>")],
    "path_traversal": [get("/download?file=../../../../etc/passwd"),
                       get("/static/..%2f..%2f..%2fwindows/win.ini")],
    "command_injection": [get("/ping?host=8.8.8.8;cat%20/etc/passwd"),
                          post("/tools", "ip=127.0.0.1|whoami")],
}


def slowloris(connections=30, seconds=12):
    """Slowloris: many web requests whose headers are sent a line at a time, never finished."""
    timed = []
    for i in range(connections):
        sport, t = 41000 + i, START + i * 0.1
        for k, p in enumerate(handshake(ATTACKER, SERVER, 80, sport)):
            timed.append((t + k * 0.001, p))
        first = f"GET /?{i} HTTP/1.1\r\nHost: {SERVER}\r\n".encode()
        timed.append((t + 0.01, eth(ATTACKER, SERVER) / IP(src=ATTACKER, dst=SERVER) /
                      TCP(sport=sport, dport=80, flags="PA") / first))
        for n, extra in enumerate(range(2, seconds, 2)):  # one more header line every 2 s
            timed.append((t + extra, eth(ATTACKER, SERVER) / IP(src=ATTACKER, dst=SERVER) /
                          TCP(sport=sport, dport=80, flags="PA") / f"X-a: {n}\r\n".encode()))
    timed.sort(key=lambda x: x[0])
    for t, p in timed:
        p.time = t
    return [p for _, p in timed]


def normal_web():
    """Ordinary browsing and logins, including a few wrong passwords: must NOT alert."""
    pages = [get(p) for p in ["/", "/about", "/search?q=opening+hours", "/products?id=12",
                              "/news?page=2&sort=date", "/contact"]]
    logins = [post("/login", f"user=nurse{i}&password=Hosp%40{i}") for i in range(4)]
    ok = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<html></html>"
    wrong = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 20\r\n\r\nWrong username/pass."
    return http_session(CLIENT, pages + logins,
                        answers=[ok] * len(pages) + [ok, wrong, ok, ok])  # one typo


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    traffic = {
        "syn_flood_dos": syn_flood(1, 2000, 4),
        "syn_flood_ddos": syn_flood(200, 3000, 4),
        "udp_flood": udp_flood(),
        "icmp_flood": icmp_flood(),
        "ping_sweep": ping_sweep(),
        "port_scan": port_scan(),
        "telnet_scan_mirai": telnet_scan(),
        "arp_spoof": arp_spoof(),
        "dns_spoof": dns_spoof(),
        "login_guessing_one_connection": http_session(
            ATTACKER, [post("/login", f"user=admin&password=guess{i:04d}") for i in range(60)]),
        "normal_web": normal_web(),
        "lateral_movement": lateral_movement(),
        "normal_file_server": normal_file_server(),
        "slowloris": slowloris(),
    }
    for name, requests in WEB_ATTACKS.items():
        traffic[name] = http_session(ATTACKER, requests)
    for name, packets in traffic.items():
        wrpcap(str(OUT / f"{name}.pcap"), packets)
        print(f"{name:<32} {len(packets):>5} packets")


if __name__ == "__main__":
    main()
