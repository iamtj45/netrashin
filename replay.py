"""Live replay for the dashboard: a recorded attack plays again in real time.

The dashboard shows the traffic like a simple Wireshark (one line per packet, in plain
words, coloured) and pops up each alert at the moment the guard raised it.

Honest by design:
  * The packets are a recording (attack_lab/pcaps, private test addresses 10.0.x.x).
  * The detection rules (rules.py) run here again packet by packet, so an alert appears
    exactly when the rule fired, never earlier. Model alerts appear when their connection
    ends, which is when the live guard judges a connection.
  * The full results (risk, message, action, CERT-In draft) come from the real pipeline:
    detector.py --sector ... on the same recording (saved in demo/replay/ by
    demo/make_replay.py, or computed on the spot).
  * Yellow ("unusual") is decided from the packet itself and what came before it, never from
    later packets.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import socket
import struct
import time
from pathlib import Path
from urllib.parse import unquote_plus

from features import read_frames
from rules import Rules

ROOT = Path(__file__).resolve().parent
PCAPS = ROOT / "attack_lab" / "pcaps"
SAVED = ROOT / "demo" / "replay"

# name: (what the judges see, recording)
ATTACKS = {
    "normal_web": "Normal traffic: browsing and logins",
    "login_guessing_one_connection": "Password guessing",
    "port_scan": "Port scan",
    "ping_sweep": "Ping sweep",
    "syn_flood_dos": "Flood from one computer (DoS)",
    "syn_flood_ddos": "Flood from 200 computers (DDoS)",
    "slowloris": "Slow attack (Slowloris)",
    "arp_spoof": "Fake gateway (ARP spoofing)",
    "dns_spoof": "Fake address answer (DNS spoofing)",
    "sql_injection": "SQL injection",
    "xss": "Cross-site scripting (XSS)",
    "path_traversal": "Path traversal",
    "command_injection": "Command injection",
    "telnet_scan_mirai": "Bots searching for victims (Mirai-style)",
    "lateral_movement": "Intruder moving inside the network",
    "udp_flood": "UDP flood",
    "icmp_flood": "Ping flood",
    "normal_file_server": "Normal traffic: 40 PCs open the shared drive",
}
SHOW = ["normal_web", "login_guessing_one_connection", "port_scan", "ping_sweep",
        "syn_flood_dos", "syn_flood_ddos", "slowloris", "arp_spoof", "dns_spoof",
        "sql_injection", "xss", "path_traversal", "command_injection", "telnet_scan_mirai",
        "lateral_movement"]
ROLES = {"10.0.0.5": "website", "10.0.0.1": "router"}  # servers in the recordings
SERVICES = {21: "file transfer", 22: "remote login (SSH)", 23: "old remote login (Telnet)",
            2323: "old remote login (Telnet)", 25: "mail", 53: "address book (DNS)",
            80: "website", 443: "secure website", 445: "shared files",
            3389: "remote desktop", 8080: "website", 8443: "secure website"}
SUSPICIOUS = ["' or", "'--", "union select", "<script", "onerror=", "../", "..%2f", ";cat",
              "|whoami", "/etc/passwd", "win.ini"]
TARGET_SECONDS = 75.0  # each attack plays for about this long (slowed down or sped up)
LIMITS = (0.0005, 3.0)


def host(ip: str) -> str:
    return f"{ip} ({ROLES[ip]})" if ip in ROLES else ip


def service(port: int) -> str:
    return f"door {port}" + (f" ({SERVICES[port]})" if port in SERVICES else "")


class Describer:
    """One packet -> plain words. Remembers only what came before (for 'unusual')."""

    def __init__(self):
        self.arp_owner: dict[str, str] = {}
        self.dns_answers: dict[int, str] = {}

    def __call__(self, frame: bytes, link: int) -> dict | None:
        mac_src = ""
        if link == 1:  # Ethernet
            mac_src = ":".join(f"{b:02x}" for b in frame[6:12])
            kind, body = frame[12:14], frame[14:]
            if kind == b"\x08\x06":
                return self.arp(body, mac_src)
            if kind != b"\x08\x00":
                return None
        elif link == 113:
            body = frame[16:]
        else:
            body = frame
        if len(body) < 20 or body[0] >> 4 != 4:
            return None
        start = (body[0] & 0x0F) * 4
        proto, src, dst = body[9], socket.inet_ntoa(body[12:16]), socket.inet_ntoa(body[16:20])
        data = body[start:]
        base = {"src": src, "dst": dst, "mac": mac_src}
        if proto == 1 and data:
            words = {8: "ping: are you awake?", 0: "ping answer: I am awake"}.get(
                data[0], "network message (ICMP)")
            return base | {"what": words, "tone": "normal"}
        if proto == 6 and len(data) >= 20:
            return base | self.tcp(data)
        if proto == 17 and len(data) >= 8:
            return base | self.udp(data, src)
        return base | {"what": "other traffic", "tone": "normal"}

    def arp(self, body: bytes, mac_src: str) -> dict | None:
        if len(body) < 28:
            return None
        op = struct.unpack("!H", body[6:8])[0]
        claimed, asked = socket.inet_ntoa(body[14:18]), socket.inet_ntoa(body[24:28])
        card = ":".join(f"{b:02x}" for b in body[8:14])
        base = {"src": card, "dst": "everyone nearby", "mac": mac_src}
        if op == 1:
            return base | {"what": f"asks: who is {host(asked)}?", "tone": "normal"}
        before = self.arp_owner.get(claimed)
        self.arp_owner.setdefault(claimed, card)
        if before and before != card:
            return base | {"what": f"says: I am {host(claimed)}, but another card said that "
                                   f"first", "tone": "odd"}
        return base | {"what": f"says: I am {host(claimed)}", "tone": "normal"}

    def tcp(self, data: bytes) -> dict:
        sport, dport = struct.unpack("!HH", data[:4])
        flags = data[13]
        payload = data[(data[12] >> 4) * 4:]
        syn, ack, rst, fin = flags & 0x02, flags & 0x10, flags & 0x04, flags & 0x01
        if rst:
            return {"what": f"{service(sport)} is closed: go away", "tone": "odd"}
        if syn and not ack:
            odd = dport in (23, 2323)
            return {"what": f"knocks on {service(dport)}", "tone": "odd" if odd else "normal"}
        if syn and ack:
            return {"what": f"{service(sport)} opens: come in", "tone": "normal"}
        if fin:
            return {"what": "says goodbye (closes the connection)", "tone": "normal"}
        if not payload:
            return {"what": "ok, got it", "tone": "quiet"}
        if 443 in (sport, dport) or 8443 in (sport, dport):
            return {"what": "locked (encrypted) data", "tone": "normal"}
        return self.http(payload, dport)

    def http(self, payload: bytes, dport: int) -> dict:
        text = payload[:600].decode("latin-1")
        first = text.split("\r\n", 1)[0]
        if first.startswith("HTTP/"):
            code = first[9:12]
            words = {"200": "sends the web page", "401": "answers: wrong username or password",
                     "403": "answers: not allowed", "404": "answers: page not found"}
            return {"what": words.get(code, f"answers ({code})"),
                    "tone": "odd" if code in ("401", "403", "404") else "normal"}
        method, _, rest = first.partition(" ")
        if method in ("GET", "POST", "PUT", "HEAD", "DELETE"):
            path = rest.rsplit(" HTTP/", 1)[0]
            body = text.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in text else ""
            readable = unquote_plus(path + (" " + body if body else ""))
            bad = next((s for s in SUSPICIOUS if s in readable.lower()), None)
            if path.startswith("/login") and method == "POST":
                user = next((p[5:] for p in body.split("&") if p.startswith("user=")), "")
                what = f"tries to log in" + (f" as '{unquote_plus(user)[:20]}'" if user else "")
            else:
                what = f"asks for page {readable[:70]}"
            if bad:
                return {"what": f"{what}  ← hidden trick: '{bad}'", "tone": "odd"}
            if "\r\n\r\n" not in text:
                what += "  (request not finished)"
            return {"what": what, "tone": "normal"}
        if dport in (80, 8080):
            return {"what": "adds one more line to an unfinished request", "tone": "normal"}
        return {"what": f"sends data to {service(dport)}", "tone": "normal"}

    def udp(self, data: bytes, src: str) -> dict:
        sport, dport = struct.unpack("!HH", data[:4])
        payload = data[8:]
        if 53 in (sport, dport) and len(payload) > 12:
            qid, flags = struct.unpack("!HH", payload[:4])
            name = dns_name(payload, 12)
            if not flags & 0x8000:
                return {"what": f"asks the address book: where is {name}?", "tone": "normal"}
            answer = dns_answer(payload)
            before = self.dns_answers.get(qid)
            self.dns_answers.setdefault(qid, answer)
            if before and before != answer:
                return {"what": f"address book answer: {name} is at {answer} (a different "
                                f"answer came first: {before})", "tone": "odd"}
            return {"what": f"address book answer: {name} is at {answer}", "tone": "normal"}
        return {"what": f"sends data to {service(dport)}", "tone": "normal"}


def dns_name(data: bytes, offset: int) -> str:
    parts = []
    while offset < len(data) and data[offset] and len(parts) < 10:
        n = data[offset]
        parts.append(data[offset + 1:offset + 1 + n].decode("latin-1"))
        offset += n + 1
    return ".".join(parts) or "?"


def dns_answer(data: bytes) -> str:
    """The first IPv4 address in a DNS answer (good enough for the recordings)."""
    i = data.rfind(b"\x00\x01\x00\x01")  # type A, class IN
    if i > 0 and len(data) >= i + 14:
        return socket.inet_ntoa(data[i + 10:i + 14])
    return "?"


def timeline(pcap: Path) -> dict:
    """Every packet as plain words, plus the rule alerts with their exact times."""
    describe, rules = Describer(), Rules()
    events, alerts, start = [], [], None
    for when, frame, link in read_frames(pcap):
        start = when if start is None else start
        t = (when - start) / 1e6
        line = describe(frame, link)
        if line:
            events.append({"t": t, **line})
        for a in rules.add(when, frame, link):
            alerts.append({"t": t, "attack": a["attack_type"], "source": a["client"]})
    duration = events[-1]["t"] if events else 0.0
    speed = min(max(duration / TARGET_SECONDS, LIMITS[0]), LIMITS[1]) if duration else 1.0
    return {"events": events, "rule_alerts": alerts, "start_us": start or 0,
            "duration": duration, "speed": speed}


def speed_words(speed: float) -> str:
    if 0.9 <= speed <= 1.1:
        return "real speed"
    if speed < 1:
        return f"slowed down {1 / speed:,.0f}× so you can follow it"
    return f"sped up {speed:.1f}×"


def reveal_times(found: list[dict], line: dict) -> list[float]:
    """When (seconds into the recording) each incident's first alert was raised."""
    out = []
    for i in found:
        rule_t = [a["t"] for a in line["rule_alerts"]
                  if a["attack"] == i["attack"] and a["source"].split(":")[0] == i["source"]]
        if rule_t:
            out.append(min(rule_t))
            continue
        # Model alert, or a rule we did not see again: the end of that source's traffic.
        mine = [e["t"] for e in line["events"] if e["src"] == i["source"]]
        out.append(max(mine) if mine else line["duration"])
    return out


if __name__ == "__main__":
    for name in SHOW:
        line = timeline(PCAPS / f"{name}.pcap")
        print(f"{name:<32} {len(line['events']):>5} lines  {line['duration']:6.2f} s  "
              f"{speed_words(line['speed']):<34} rule alerts: "
              f"{sorted({a['attack'] for a in line['rule_alerts']})}")
