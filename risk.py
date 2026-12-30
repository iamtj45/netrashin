"""Phase 6: the 0-100 risk score for every connection, so staff know what to fix first.

From the project plan:
    Risk = 100 x ( a x attack confidence + b x old lock + c x sector sensitivity ),  a + b + c = 1

  attack confidence  the detector's confidence for a flagged attack, 0 for normal traffic.
                     (For traffic judged normal, the model's raw number is not a chance of
                     attack, because the model was trained on balanced classes, so it is
                     not used.)
  old lock           1 = old, downgraded or no lock at all (plain text);  0 = quantum-safe;
                     0.5 = not known (handshake not seen, or a protocol we do not check yet)
  sector sensitivity from sectors/<sector>.json (hospital 0.9, bank 1.0, government 0.8)

The weights a, b, c are the team's choice: change WEIGHTS below, or add
"risk_weights": {"attack": .., "lock": .., "sector": ..} to a sector's settings file.

The lock of each connection comes from the Phase 2 lock checker (tshark), run on the same
capture file or interface: LockTable.from_file(pcap) or LockTable.live(interface).
"""

import json
import shutil
import subprocess
import threading
from pathlib import Path

from lock_checker import LockChecker, tshark_command

ROOT = Path(__file__).resolve().parent
WEIGHTS = {"attack": 0.6, "lock": 0.2, "sector": 0.2}
LEVELS = [(90, "critical"), (70, "high"), (40, "medium"), (0, "low")]

LOCK_TERM = {"safe": 0.0, "old": 1.0, "downgraded": 1.0, "none": 1.0, "unknown": 0.5,
             "not seen": 0.5, "not checked": 0.5}
# Services that send everything readable, with no lock at all.
PLAIN_PORTS = {21: "FTP", 23: "Telnet", 2323: "Telnet", 25: "mail (SMTP)", 53: "DNS",
               69: "TFTP", 80: "web (HTTP)", 110: "mail (POP3)", 143: "mail (IMAP)",
               161: "SNMP", 1883: "MQTT", 5060: "SIP", 8000: "web (HTTP)", 8080: "web (HTTP)"}
# Services that normally use TLS, where a missing handshake means we did not see it.
TLS_PORTS = {443, 465, 636, 853, 993, 995, 5061, 8443}


def split(endpoint: str) -> tuple[str, int | None]:
    """'10.0.0.5:443' -> ('10.0.0.5', 443); 'port 443' -> ('', 443); other -> (text, None)."""
    text = (endpoint or "").strip()
    if text.startswith("port ") and text[5:].isdigit():
        return "", int(text[5:])
    host, _, port = text.rpartition(":")
    if host and port.isdigit() and host.count(".") == 3:
        return host, int(port)
    return text, None


class LockTable:
    """The lock of every secure connection seen by tshark, looked up by address and port."""

    def __init__(self):
        self.checker = LockChecker()
        self.by_connection: dict[tuple, dict] = {}
        self.by_server: dict[tuple, dict] = {}
        self.lock = threading.Lock()
        self.process = None

    @classmethod
    def from_file(cls, pcap: Path) -> "LockTable":
        table = cls()
        process = table.start(["-r", str(pcap)])
        if process:
            table.read(process)
        return table

    @classmethod
    def live(cls, interface: str) -> "LockTable":
        table = cls()
        table.process = table.start(["-i", interface])
        if table.process:
            threading.Thread(target=table.read, args=(table.process,), daemon=True).start()
        return table

    def start(self, source: list[str]):
        if not shutil.which("tshark"):
            print("  (tshark not found: locks are 'not checked' in the risk score)", flush=True)
            return None
        return subprocess.Popen(tshark_command(source), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, errors="replace")

    def read(self, process) -> None:
        for line in process.stdout:
            row = self.checker.feed(line)
            if row:
                self.add(row)
        for row in self.checker.leftovers():
            self.add(row)
        process.wait()

    def add(self, row: dict) -> None:
        client = (row["client_ip"], int(row["client_port"] or 0))
        server = (row["server_ip"], int(row["server_port"] or 0))
        with self.lock:
            self.by_connection[(client, server)] = row
            self.by_server[server] = row

    def stop(self) -> None:
        if self.process:
            self.process.terminate()

    def find(self, client: str, server: str) -> tuple[str, str]:
        """Return (status, words) for one connection or alert target."""
        c, s = split(client), split(server)
        with self.lock:
            row = self.by_connection.get((c, s)) or self.by_connection.get((s, c)) or \
                self.by_server.get(s) or self.by_server.get(c)
        if row:
            return row["status"], f"{row['status']} ({row['lock']}, {row['version']})"
        port = s[1] if s[1] is not None else c[1]
        if port in PLAIN_PORTS:
            return "none", f"none: {PLAIN_PORTS[port]} sends everything readable"
        if port in TLS_PORTS:
            return "not seen", "not seen (the secure handshake was not captured)"
        return "not checked", "not checked (not a TLS connection)"


class RiskScorer:
    def __init__(self, sector: str, locks: LockTable | None = None):
        settings = json.loads((ROOT / "sectors" / f"{sector}.json").read_text())
        self.sector = sector
        self.sensitivity = float(settings.get("sensitivity", 0.5))
        self.weights = settings.get("risk_weights", WEIGHTS)
        total = sum(self.weights.values())
        if abs(total - 1) > 1e-6:
            raise SystemExit(f"risk weights for {sector} add up to {total}, not 1")
        self.locks = locks or LockTable()

    def score(self, row: dict) -> dict:
        """Add risk, risk_level and lock to one detector result."""
        status, words = self.locks.find(row.get("client", ""), row.get("server", ""))
        attack = float(row.get("confidence") or 0) if row.get("attack_type") != "Normal" else 0.0
        w = self.weights
        risk = round(100 * (w["attack"] * attack + w["lock"] * LOCK_TERM.get(status, 0.5)
                            + w["sector"] * self.sensitivity))
        level = next(name for floor, name in LEVELS if risk >= floor)
        return {"risk": risk, "risk_level": level, "lock": words}


def describe_formula(sector: str) -> str:
    scorer = RiskScorer(sector)
    w = scorer.weights
    return (f"Risk = 100 x ({w['attack']} x attack confidence + {w['lock']} x old lock + "
            f"{w['sector']} x {scorer.sensitivity} {sector} sensitivity)")


if __name__ == "__main__":
    for sector in ("hospital", "bank", "government"):
        s = RiskScorer(sector)
        print(describe_formula(sector))
        for name, row in [("sure attack, plain-text service", {"attack_type": "DoS", "confidence": 1,
                                                               "server": "10.0.0.5:80"}),
                          ("sure attack, lock not checked", {"attack_type": "DoS", "confidence": 1,
                                                             "server": "10.0.0.5:22"}),
                          ("normal, plain text", {"attack_type": "Normal", "confidence": 0.8,
                                                  "server": "10.0.0.5:80"}),
                          ("normal, lock not checked", {"attack_type": "Normal",
                                                        "server": "10.0.0.5:22"})]:
            r = s.score(row)
            print(f"   {name:<32} {r['risk']:>3} {r['risk_level']}")
