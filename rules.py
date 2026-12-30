"""Rule-based detectors: attacks that are clear from packets over time.

The LightGBM model judges one connection at a time. Some attacks only show when you look
at many packets together (a scan touches many ports, a flood sends many packets, spoofing
changes who claims an address), and some sit inside readable web requests. These rules
cover them. Each rule says in plain words why it fired.

  Recon        port scan, network sweep (failed attempts only), ping sweep
  DoS / DDoS   SYN flood, UDP flood, ICMP flood (many senders = DDoS), Slowloris
  Spoofing     ARP spoofing, DNS spoofing
  Botnet       Mirai-style Telnet scanning
  Infiltration an inside machine reaching many other inside machines on admin ports
               (lateral movement: how an intruder spreads after breaking in)
  Web attack   SQL injection, XSS, path traversal, command injection (plain HTTP only)
  Brute force  many login attempts to one page (also over a single connection)
  Recon        web directory scan: many "page not found" answers (server logs only)

The web rules read plain HTTP from the network. For HTTPS they read the web server's own
access log instead (log_watcher.py), so encryption is never broken.

Limits are set for an office network and can be tuned in LIMITS below.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import ipaddress
import re
import socket
from functools import lru_cache
import struct
from collections import defaultdict, deque
from urllib.parse import unquote_plus

# name: (how many, within how many seconds)
LIMITS = {
    "port_scan": (25, 10),      # different ports on one host
    "network_sweep": (20, 10),  # different hosts on one port
    "ping_sweep": (15, 10),     # different hosts pinged
    "syn_flood": (300, 5),      # connection openings to one host:port
    "udp_flood": (2000, 5),     # UDP packets to one host:port
    "icmp_flood": (500, 5),     # pings to one host
    "telnet_scan": (10, 30),    # different hosts on Telnet ports
    "login_tries": (20, 30),    # login requests to one page
    "web_scan": (30, 30),       # "page not found" answers to one visitor (needs server logs)
    "lateral": (10, 60),        # different inside machines tried on admin ports, by one inside machine
}
# Ports used to log in to or control another machine: SSH, Windows RPC/file sharing,
# remote desktop, PowerShell remoting, VNC.
ADMIN_PORTS = {22, 135, 139, 445, 3389, 5900, 5985, 5986}
SLOW_REQUESTS, SLOW_SECONDS = 20, 5  # Slowloris: 20+ web requests unfinished after 5 s
NO_ANSWER = 3                        # seconds before an unanswered connection counts as failed
DDOS_SENDERS = 10   # a flood from at least this many machines is called DDoS
QUIET = 30          # seconds before the same alert is raised again

TCP, UDP, ICMP = 6, 17, 1
SYN, ACK = 0x02, 0x10
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ")
LOGIN_PATH = re.compile(r"login|signin|sign-in|auth|wp-login|admin", re.I)
WEB_SIGNS = [
    ("SQL injection", re.compile(
        r"('|%27)\s*(or|and)\s*('?\d|'[^']*'\s*=)|union(\s|/\*.*?\*/)+select|"
        r"\b(sleep|benchmark|pg_sleep)\s*\(|;\s*(drop|insert|update|delete)\s|"
        r"information_schema|'\s*--|\bxp_cmdshell\b", re.I)),
    ("Cross-site scripting (XSS)", re.compile(
        r"<\s*script|javascript:|\bon(error|load|mouseover|focus)\s*=|<\s*(img|svg|iframe)[^>]*"
        r"\bon\w+\s*=|document\.cookie", re.I)),
    ("Path traversal", re.compile(r"\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini", re.I)),
    ("Command injection", re.compile(
        r"(;|\||&&|`|\$\()\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|ping)\b", re.I)),
]


@lru_cache(maxsize=65536)
def inside(address: str) -> bool:
    return ipaddress.ip_address(address).is_private


def ip(raw: bytes) -> str:
    return socket.inet_ntoa(raw)


def mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


class Window:
    """Things seen per key in the last few seconds."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self.events: dict = defaultdict(deque)

    def add(self, key, time: float, item=None) -> deque:
        events = self.events[key]
        events.append((time, item))
        while events and events[0][0] < time - self.seconds:
            events.popleft()
        return events

    def count(self, key, time: float) -> int:
        """How many things were seen for key in the window, without adding one."""
        events = self.events.get(key)
        while events and events[0][0] < time - self.seconds:
            events.popleft()
        return len(events) if events else 0

    def distinct(self, key, time: float, item) -> int:
        return len({i for _, i in self.add(key, time, item)})

    def tidy(self, now: float) -> None:
        for key in [k for k, e in self.events.items() if not e or e[-1][0] < now - self.seconds]:
            del self.events[key]


class Rules:
    def __init__(self):
        self.windows = {name: Window(seconds) for name, (_, seconds) in LIMITS.items()}
        self.last_alert: dict = {}
        self.arp_table: dict[str, tuple[str, float]] = {}   # IP -> (MAC, last seen)
        self.dns_answers: dict = {}                         # (client, id, name) -> answers
        self.pending: dict = defaultdict(dict)              # src -> {(dst, port): time}
        self.unfinished: dict = defaultdict(dict)           # (src, dst, port) -> {conn: start}
        self.packets = 0
        self.sender = None
        self.replies = Window(LIMITS["udp_flood"][1])     # UDP packets sent, per (machine, port)

    # ----- entry point -----

    def add(self, time_us: int, frame: bytes, link: int) -> list[dict]:
        """Feed one captured frame. Returns alerts (usually none)."""
        time = time_us / 1e6
        self.packets += 1
        if self.packets % 50_000 == 0:
            for window in [*self.windows.values(), self.replies]:
                window.tidy(time)
            for table in (self.pending, self.unfinished):
                for key in [k for k, v in table.items() if not v]:
                    del table[key]
        self.sender = None                               # hardware address, if known
        if link == 1 and len(frame) >= 14:              # Ethernet
            self.sender = frame[6:12]
            kind, body = frame[12:14], frame[14:]
            if kind == b"\x81\x00" and len(frame) >= 18:  # VLAN tag
                kind, body = frame[16:18], frame[18:]
            if kind == b"\x08\x06":
                return self.arp(time, body)
            if kind != b"\x08\x00":
                return []
        elif link == 113 and len(frame) >= 16:           # Linux "any" interface
            if frame[14:16] == b"\x08\x06":
                return self.arp(time, frame[16:])
            if frame[14:16] != b"\x08\x00":
                return []
            body = frame[16:]
        else:
            body = frame
        return self.ipv4(time, body)

    def alert(self, time, kind, attack, attacker, target, reason) -> list[dict]:
        # A DDoS has many changing senders, so one alert per target is enough.
        key = (kind, "many" if attack == "DDoS" else attacker, target)
        if time - self.last_alert.get(key, -1e9) < QUIET:
            return []
        self.last_alert[key] = time
        return [{"time": time, "attack_type": attack, "rule": kind, "client": attacker,
                 "server": target, "confidence": 1.0, "found_by": "rule", "reasons": reason}]

    # ----- ARP -----

    def arp(self, time, body: bytes) -> list[dict]:
        if len(body) < 28 or body[2:4] != b"\x08\x00":
            return []
        sender_mac, sender_ip = mac(body[8:14]), ip(body[14:18])
        if sender_ip == "0.0.0.0":
            return []
        known = self.arp_table.get(sender_ip)
        self.arp_table[sender_ip] = (sender_mac, time)
        if known and known[0] != sender_mac and time - known[1] < 3600:
            return self.alert(time, "arp_spoof", "Spoofing", sender_mac, sender_ip,
                              f"ARP spoofing: {sender_ip} moved from device {known[0]} to "
                              f"{sender_mac}; someone may be pretending to be this address")
        return []

    # ----- IP -----

    def ipv4(self, time, packet: bytes) -> list[dict]:
        if len(packet) < 20 or packet[0] >> 4 != 4:
            return []
        start = (packet[0] & 15) * 4
        proto, src, dst = packet[9], ip(packet[12:16]), ip(packet[16:20])
        if struct.unpack_from("!H", packet, 6)[0] & 0x1FFF:
            return []  # later fragment
        if proto == ICMP and len(packet) > start:
            return self.icmp(time, src, dst, packet[start])
        if proto == TCP and len(packet) >= start + 20:
            sport, dport = struct.unpack_from("!HH", packet, start)
            flags = packet[start + 13]
            payload = packet[start + (packet[start + 12] >> 4) * 4:]
            return self.tcp(time, src, dst, sport, dport, flags, payload)
        if proto == UDP and len(packet) >= start + 8:
            sport, dport = struct.unpack_from("!HH", packet, start)
            return self.udp(time, src, dst, sport, dport, packet[start + 8:], packet[8])
        return []

    def icmp(self, time, src, dst, kind) -> list[dict]:
        if kind != 8:  # only echo requests ("ping")
            return []
        alerts = []
        hosts = self.windows["ping_sweep"].distinct(src, time, dst)
        if hosts >= LIMITS["ping_sweep"][0]:
            alerts += self.alert(time, "ping_sweep", "Recon", src, "network",
                                 f"Ping sweep: {src} pinged {hosts} different machines in "
                                 f"{LIMITS['ping_sweep'][1]} s, looking for live targets")
        alerts += self.flood(time, "icmp_flood", src, dst, "ICMP (ping) flood")
        return alerts

    def tcp(self, time, src, dst, sport, dport, flags, payload) -> list[dict]:
        alerts = []
        if flags & SYN and flags & ACK:            # the server answered: not a failed try
            self.pending[dst].pop((src, sport), None)
        elif flags & 0x04 and not payload:         # RST: the server refused
            if self.pending[dst].pop((src, sport), None) is not None:
                alerts += self.failed_try(time, dst, src, sport)
        if flags & SYN and not flags & ACK:  # a new connection is being opened
            alerts += self.expire_pending(time, src)
            self.pending[src][(dst, dport)] = time
            ports = self.windows["port_scan"].distinct((src, dst), time, dport)
            if ports >= LIMITS["port_scan"][0]:
                alerts += self.alert(time, "port_scan", "Recon", src, dst,
                                     f"Port scan: {src} tried {ports} different ports on {dst} "
                                     f"in {LIMITS['port_scan'][1]} s")
            if dport in (23, 2323):
                hosts = self.windows["telnet_scan"].distinct(src, time, dst)
                if hosts >= LIMITS["telnet_scan"][0]:
                    alerts += self.alert(time, "telnet_scan", "Botnet", src, "Telnet",
                                         f"Mirai-style botnet scanning: {src} tried Telnet on "
                                         f"{hosts} machines; infected IoT devices spread this way")
            alerts += self.flood(time, "syn_flood", src, f"{dst}:{dport}", "SYN flood")
            if dport in ADMIN_PORTS and inside(src) and inside(dst):
                hosts = self.windows["lateral"].distinct(src, time, dst)
                if hosts >= LIMITS["lateral"][0]:
                    alerts += self.alert(time, "lateral", "Infiltration", src, "inside network",
                                         f"Possible intruder spreading: {src} tried to log in to "
                                         f"{hosts} inside machines (remote desktop / file sharing / "
                                         f"SSH ports) in {LIMITS['lateral'][1]} s. Check {src} "
                                         f"for malware")
        if payload:
            alerts += self.slow_requests(time, src, sport, dst, dport, flags, payload)
        if payload[:8].startswith(HTTP_METHODS):
            alerts += self.http(time, src, dst, dport, payload)
        return alerts

    def expire_pending(self, time, src) -> list[dict]:
        """Connection tries from src that were never answered count as failed."""
        alerts = []
        old = [k for k, t in self.pending[src].items() if time - t > NO_ANSWER]
        for dst, dport in old:
            del self.pending[src][(dst, dport)]
            alerts += self.failed_try(time, src, dst, dport)
        return alerts

    def failed_try(self, time, src, dst, dport) -> list[dict]:
        """Network sweep: failed tries on one port across many machines.

        Browsing reaches many servers too, but they answer. A sweep mostly hits
        machines where nothing is listening, so its tries fail.
        """
        hosts = self.windows["network_sweep"].distinct((src, dport), time, dst)
        if hosts >= LIMITS["network_sweep"][0]:
            return self.alert(time, "network_sweep", "Recon", src, f"port {dport}",
                              f"Network sweep: {src} tried port {dport} on {hosts} machines "
                              f"in {LIMITS['network_sweep'][1]} s and was refused or ignored")
        return []

    def slow_requests(self, time, src, sport, dst, dport, flags, payload) -> list[dict]:
        """Slowloris: many web requests kept open by sending the headers very slowly."""
        group, conn = self.unfinished[(src, dst, dport)], sport
        if payload[:8].startswith(HTTP_METHODS) and conn not in group:
            group[conn] = time
        if conn in group and (b"\r\n\r\n" in payload or flags & 0x05):  # finished, FIN, RST
            del group[conn]
            return []
        if conn not in group:
            return []
        stuck = sum(1 for start in group.values() if time - start > SLOW_SECONDS)
        if stuck >= SLOW_REQUESTS:
            return self.alert(time, "slowloris", "DoS", src, f"{dst}:{dport}",
                              f"Slowloris: {src} keeps {stuck} web requests open on {dst}:{dport} "
                              f"by sending their headers very slowly, to use up the server")
        return []

    def udp(self, time, src, dst, sport, dport, payload, hops=0) -> list[dict]:
        alerts = []
        if sport == 53 and len(payload) >= 12:
            alerts += self.dns(time, src, dst, payload, hops)
        self.replies.add((src, sport), time)  # everything a machine sends from this port
        if dport not in (53, 123, 443):  # busy normal services (DNS, time, QUIC)
            # A flood is one-way. Remote desktop, video calls and games over UDP get
            # answers back from the same port: those are conversations, not floods.
            if self.replies.count((dst, dport), time) * 10 < LIMITS["udp_flood"][0]:
                alerts += self.flood(time, "udp_flood", src, f"{dst}:{dport}", "UDP flood")
        return alerts

    def flood(self, time, kind, src, target, name) -> list[dict]:
        events = self.windows[kind].add(target, time, src)
        limit, seconds = LIMITS[kind]
        if len(events) < limit:
            return []
        senders = len({s for _, s in events})
        attack = "DDoS" if senders >= DDOS_SENDERS else "DoS"
        attacker = f"{senders} machines" if senders >= DDOS_SENDERS else src
        return self.alert(time, kind, attack, attacker, target,
                          f"{name}: {len(events)} packets to {target} in {seconds} s from "
                          f"{senders} machine{'s' if senders > 1 else ''}")

    # ----- readable web requests -----

    def http(self, time, src, dst, dport, payload) -> list[dict]:
        head = payload[:4096].decode("latin-1")
        parts = head.split("\r\n", 1)[0].split(" ")
        if len(parts) < 2:
            return []
        body = head.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in head else ""
        return self.web_request(time, src, f"{dst}:{dport}", parts[0], parts[1], body)

    def web_request(self, time, src, target, method, path, body="", status=None) -> list[dict]:
        """Check one web request, read from the network or from a server's access log."""
        text = unquote_plus(unquote_plus(path + " " + body))
        alerts = []
        for name, sign in WEB_SIGNS:
            found = sign.search(text)
            if found:
                alerts += self.alert(time, name, "Web attack", src, target,
                                     f"{name} in a web request from {src}: "
                                     f"\"{found.group(0)[:60]}\" in {method} {path[:80]}")
        if method == "POST" and LOGIN_PATH.search(path.split("?")[0]):
            tries = len(self.windows["login_tries"].add((src, target, path.split("?")[0]), time))
            if tries >= LIMITS["login_tries"][0]:
                alerts += self.alert(time, "login_tries", "Brute force", src, target,
                                     f"Password guessing: {tries} login attempts to "
                                     f"{path.split('?')[0]} in {LIMITS['login_tries'][1]} s from {src}")
        if status == 404:
            misses = self.windows["web_scan"].distinct((src, target), time, path)
            if misses >= LIMITS["web_scan"][0]:
                alerts += self.alert(time, "web_scan", "Recon", src, target,
                                     f"Web directory scan: {src} asked for {misses} pages that do "
                                     f"not exist in {LIMITS['web_scan'][1]} s, hunting for hidden "
                                     f"admin pages or backups")
        return alerts

    # ----- DNS -----

    def dns(self, time, server, client, payload, hops=0) -> list[dict]:
        """DNS spoofing: two different answers to the same question, from different machines.

        A real DNS server may answer a repeated question with other addresses (big sites
        rotate them), so different answers alone are not enough. A forged answer is sent by
        another machine pretending to be the server, so it arrives with a different IP
        time-to-live (hop count) than the real server's answers.
        """
        txid, flags, questions, answers = struct.unpack_from("!HHHH", payload)
        if not flags & 0x8000 or questions != 1:
            return []
        name, offset = read_name(payload, 12)
        if name is None:
            return []
        offset += 4
        addresses = set()
        for _ in range(answers):
            _, offset = read_name(payload, offset)
            if offset is None or offset + 10 > len(payload):
                break
            kind, _, _, size = struct.unpack_from("!HHIH", payload, offset)
            offset += 10
            if kind == 1 and size == 4:
                addresses.add(ip(payload[offset:offset + 4]))
            offset += size
        key = (client, txid, name)
        seen = self.dns_answers.get(key)
        self.dns_answers[key] = (addresses, time, server, hops, self.sender)
        if len(self.dns_answers) > 20_000:
            self.dns_answers = {k: v for k, v in self.dns_answers.items() if v[1] > time - 10}
        if (seen and time - seen[1] < 5 and addresses and seen[0]
                and not addresses & seen[0]):
            if self.sender and seen[4] and self.sender != seen[4]:
                proof = f"sent by two different network cards ({mac(seen[4])} and {mac(self.sender)})"
            elif hops != seen[3]:
                proof = f"that travelled different distances ({seen[3]} vs {hops} hops left)"
            else:
                return []  # the real server simply answered twice
            return self.alert(time, "dns_spoof", "Spoofing", server, client,
                              f"DNS spoofing: two different answers for {name} "
                              f"({', '.join(sorted(seen[0]))} and {', '.join(sorted(addresses))}), "
                              f"both claiming to be from {server}, {proof}; one of them is fake")
        return []


def read_name(data: bytes, offset: int) -> tuple[str | None, int | None]:
    """Read a DNS name; returns (name, offset after it)."""
    labels, jumped, end, hops = [], False, None, 0
    while offset < len(data) and hops < 64:
        length = data[offset]
        hops += 1
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                return None, None
            if not jumped:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumped = True
            continue
        labels.append(data[offset + 1:offset + 1 + length].decode("latin-1"))
        offset += 1 + length
    else:
        return None, None
    return ".".join(labels), (end if jumped else offset)
