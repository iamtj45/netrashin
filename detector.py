"""Phase 3 detector: find attacks in traffic with the trained model, and say why.

  python detector.py file captures/x.pcap     check a saved .pcap
  python detector.py live --seconds 60        check live traffic (Ctrl+C to stop)

Two detectors run side by side:
  model   LightGBM, one connection at a time (trained on CSE-CIC-IDS2018)
  rules   rules.py, patterns over many packets: scans, floods, spoofing, web attacks

Results go to alerts/<name>.csv. Every flow gets:
  attack type   the model's best guess (Normal, DoS, DDoS, Brute force, ...)
  confidence    how sure the model is that this is an attack (0 to 1)
  found_by      "model" (LightGBM) or "rule" (too many connections to one service)
  reasons       the 3 traffic signs that pushed the model most (SHAP values)

Flows are built with features.py, which follows the dataset's own rules, so the model
sees the same kind of numbers it was trained on.

Only watch networks you own or have written permission to watch.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
import csv
import json
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd

from features import FlowTable, ip_part, read_frames
from rules import Rules
from watcher import ROOT, default_interface, stamp

MODELS, ALERTS = ROOT / "models", ROOT / "alerts"
THREADS = 8  # this computer is shared; a laptop can use its own count
IDLE_SECONDS = 5  # live: a flow quiet for this long is checked without waiting for its end
REPEAT_WINDOW, REPEAT_LIMIT = 30, 20  # rule: 20+ connections to one login service in 30 s
# Services where every new connection is a login: SSH, FTP, Telnet, mail, SMB, databases,
# remote desktop, VNC. (Web logins are counted from the requests themselves in rules.py.)
LOGIN_PORTS = {21, 22, 23, 25, 110, 143, 445, 993, 995, 1433, 3306, 3389, 5432, 5900}
# Classes whose dataset labels are unreliable must be more certain. Web attacks: at 0.95 the
# dataset's attacked web server kept all 142 attack flows and lost all 594 false alarms
# (normal lab browsing); rules.py and log_watcher.py catch web attacks from the requests.
CLASS_LEVEL = {"Infiltration": 0.95, "Web attack": 0.95}

# Plain words for each traffic sign, for staff and for the LLM in Phase 4.
WORDS = {
    "Protocol": "type of connection (TCP/UDP)",
    "Flow Duration": "how long the connection lasted",
    "Tot Fwd Pkts": "packets sent by the client", "Tot Bwd Pkts": "packets sent back by the server",
    "TotLen Fwd Pkts": "data sent by the client", "TotLen Bwd Pkts": "data sent back by the server",
    "Fwd Pkt Len Max": "largest client packet", "Fwd Pkt Len Min": "smallest client packet",
    "Fwd Pkt Len Mean": "average client packet size", "Fwd Pkt Len Std": "spread of client packet sizes",
    "Bwd Pkt Len Max": "largest server packet", "Bwd Pkt Len Min": "smallest server packet",
    "Bwd Pkt Len Mean": "average server packet size", "Bwd Pkt Len Std": "spread of server packet sizes",
    "Flow Byts/s": "data per second", "Flow Pkts/s": "packets per second",
    "Flow IAT Mean": "average gap between packets", "Flow IAT Std": "spread of gaps between packets",
    "Flow IAT Max": "longest pause", "Flow IAT Min": "shortest gap between packets",
    "Fwd IAT Tot": "client sending time", "Fwd IAT Mean": "average gap between client packets",
    "Fwd IAT Std": "spread of client gaps", "Fwd IAT Max": "longest client pause",
    "Fwd IAT Min": "shortest client gap", "Bwd IAT Tot": "server sending time",
    "Bwd IAT Mean": "average gap between server packets", "Bwd IAT Std": "spread of server gaps",
    "Bwd IAT Max": "longest server pause", "Bwd IAT Min": "shortest server gap",
    "Fwd Header Len": "client header bytes", "Bwd Header Len": "server header bytes",
    "Fwd Pkts/s": "client packets per second", "Bwd Pkts/s": "server packets per second",
    "Pkt Len Min": "smallest packet", "Pkt Len Max": "largest packet",
    "Pkt Len Mean": "average packet size", "Pkt Len Std": "spread of packet sizes",
    "Pkt Len Var": "variation of packet sizes", "URG Flag Cnt": "urgent flag used",
    "Down/Up Ratio": "replies per request", "Fwd Act Data Pkts": "client packets carrying data",
}


class Detector:
    def __init__(self, threshold: float | None = None):
        info = json.loads((MODELS / "attack_model.json").read_text())
        self.booster = lgb.Booster(model_file=str(MODELS / "attack_model.txt"))
        self.features, self.classes = info["features"], info["classes"]
        self.normal = self.classes.index("Normal")
        # Confidence needed before a flow counts as an attack (see train_model.py final).
        self.threshold = threshold if threshold is not None else info.get("threshold", 0.5)
        self.recent: dict[tuple, list[int]] = {}  # for the repeated-connection rule

    def check(self, flows: list) -> list[dict]:
        if not flows:
            return []
        table = pd.DataFrame([f.features() for f in flows])[self.features]
        chance = self.booster.predict(table, num_threads=THREADS)  # one column per class
        # SHAP values (TreeSHAP, built into LightGBM): per class, one per feature + bias.
        width = len(self.features) + 1
        shap = self.booster.predict(table, pred_contrib=True, num_threads=THREADS).reshape(
            len(table), -1, width)
        results = []
        for i, flow in enumerate(flows):
            confidence = 1 - chance[i, self.normal]
            attack_chance = chance[i].copy()
            attack_chance[self.normal] = -1
            best = int(attack_chance.argmax())
            is_attack = confidence >= max(self.threshold,
                                          CLASS_LEVEL.get(self.classes[best], 0))
            # Explain the class we report: the attack type, or Normal.
            shown = best if is_attack else self.normal
            push = shap[i, shown, :-1]
            top = np.argsort(-push)[:3]
            reasons = "; ".join(
                f"{WORDS.get(self.features[j], self.features[j])} = "
                f"{nice(self.features[j], table.iat[i, j])}" for j in top if push[j] > 0)
            result = {
                "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(flow.start / 1e6)),
                "client": f"{socket.inet_ntoa(flow.src)}:{flow.sport}",
                "server": f"{socket.inet_ntoa(flow.dst)}:{flow.dport}",
                "protocol": {6: "TCP", 17: "UDP"}.get(flow.proto, flow.proto),
                "packets": flow.packets,
                "attack_type": self.classes[best] if is_attack else "Normal",
                "confidence": round(float(confidence), 3),
                "found_by": "model",
                "reasons": reasons,
            }
            if not flow.carries_data:
                # Only the opening or closing of a connection, no data: too little to judge.
                result |= {"attack_type": "Normal", "confidence": 0.0, "found_by": "-",
                           "reasons": "no data in this flow, not judged"}
            self.repeat_rule(flow, result)
            results.append(result)
        return results

    def repeat_rule(self, flow, result: dict) -> None:
        """Rule: one machine opening very many connections to the same login service.

        Password-guessing tools often open a new short connection for every try. Each one
        looks normal alone, so the model cannot see it; the count over time shows it.
        """
        if not flow.carries_data or flow.proto != 6 or flow.dport not in LOGIN_PORTS:
            return
        key = (flow.src, flow.dst, flow.dport, flow.proto)
        recent = self.recent.setdefault(key, [])
        recent.append(flow.start)
        while recent and recent[0] < flow.start - REPEAT_WINDOW * 1_000_000:
            recent.pop(0)
        if len(recent) >= REPEAT_LIMIT and result["attack_type"] == "Normal":
            result |= {"attack_type": "Brute force", "confidence": 1.0, "found_by": "rule",
                       "reasons": f"{len(recent)} connections from this machine to "
                                  f"{socket.inet_ntoa(flow.dst)}:{flow.dport} in "
                                  f"{REPEAT_WINDOW} s (limit {REPEAT_LIMIT})"}


def nice(feature: str, value: float) -> str:
    """Show a number with a unit people understand."""
    if "IAT" in feature or feature == "Flow Duration":
        return f"{value / 1e6:.3f} s" if value >= 1e5 else f"{value / 1e3:.1f} ms"
    if feature.endswith("/s"):
        return f"{value:,.0f}/s"
    return f"{value:,.0f}" if float(value).is_integer() else f"{value:,.1f}"


COLUMNS = ["time", "client", "server", "protocol", "packets", "attack_type", "confidence",
           "found_by", "reasons", "sector", "risk", "risk_level", "lock", "explanation",
           "explained_by", "action", "action_status", "report"]


OUT: Path | None = None  # --out: where to save results (the dashboard reads this file)


class Report:
    """Print alerts as they come and save every result to CSV.

    With an explainer (--sector), each alert also gets a plain message for that sector's
    staff (explainer.py). The LLM is asked in the background, so a slow answer never holds
    up packet capture; the message is printed and saved when it arrives.
    """

    explainer = None  # set by --sector
    responder = None  # set by --sector (Phase 5); really blocks only with --enforce
    scorer = None     # set by --sector (Phase 6): risk score and lock of every connection
    drafter = None    # set by --sector (Phase 6): CERT-In report draft per incident

    def __init__(self, csv_path: Path, show_normal: bool):
        ALERTS.mkdir(exist_ok=True)
        self.path, self.show_normal = csv_path, show_normal
        self.file = open(csv_path, "w", newline="")
        self.writer = csv.DictWriter(self.file, fieldnames=COLUMNS, extrasaction="ignore",
                                     restval="")
        self.writer.writeheader()
        self.count = Counter()
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(1) if self.explainer else None
        self.drafts_shown: set[str] = set()

    def add(self, results: list[dict]) -> None:
        for r in results:
            if isinstance(r["time"], float):  # rule alerts carry epoch seconds
                r["time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["time"]))
            self.count[r["attack_type"]] += 1
            attack = r["attack_type"] != "Normal"
            if self.scorer:
                r.update(self.scorer.score(r), sector=self.scorer.sector)
            if attack or self.show_normal:
                risk = f"risk {r['risk']:>3}  " if self.scorer else ""
                print(f"{r['time'][11:]}  {r['attack_type'].upper():<12} "
                      f"{r['confidence']:>5.0%} {r['found_by']:<5}  {risk}{r['client']:>21} -> "
                      f"{r['server']:<21}  {r['reasons']}", flush=True)
            if attack and self.responder:
                r.update(self.responder.decide(r))
                print(f"   ⛔ [{self.responder.sector}] {r['action']}  ({r['action_status']})",
                      flush=True)
            if attack and self.pool:
                self.pool.submit(self.explain_and_save, r)
            else:
                self.save(r)
        with self.lock:
            self.file.flush()

    def explain_and_save(self, r: dict) -> None:
        try:
            r.update(self.explainer.explain(r))
        except Exception as error:  # never lose an alert because of the explainer
            r.update(explanation=f"(no explanation: {error})", explained_by="error")
        if r["explained_by"] in ("llm", "backup"):
            print(f"   ↳ [{r['explained_by']}] {r['explanation']}", flush=True)
        if self.drafter:
            try:
                path = self.drafter.draft(r, str(self.path.resolve().relative_to(ALERTS.parent, walk_up=True)))
                if path and path not in self.drafts_shown:
                    self.drafts_shown.add(path)
                    print(f"   📄 CERT-In draft: {path}", flush=True)
                r["report"] = path
            except Exception as error:  # never lose an alert because of the drafter
                r["report"] = f"(no draft: {error})"
        self.save(r)

    def save(self, r: dict) -> None:
        with self.lock:
            self.writer.writerow(r)
            self.file.flush()

    def close(self) -> None:
        if self.pool:
            self.pool.shutdown(wait=True)
        self.file.close()
        attacks = sum(n for kind, n in self.count.items() if kind != "Normal")
        print(f"\n{sum(self.count.values())} flows checked, {attacks} flagged as attacks: "
              f"{dict(self.count.most_common())}\nSaved to {self.path}")
        if self.explainer:
            print(f"Explanations ({self.explainer.sector}): {self.explainer.stats}")
        if self.responder:
            print(f"Actions ({self.responder.sector}): {self.responder.stats}  "
                  f"-> python responder.py list")
        if self.drafter:
            self.drafter.finish()
            print(f"CERT-In drafts: {len(self.drafts_shown)} in reports/  {self.drafter.stats}")
        if self.scorer:
            self.scorer.locks.stop()


def check_file(pcap: Path, detector: Detector, show_normal: bool) -> None:
    report = Report(OUT or ALERTS / f"{pcap.stem}.csv", show_normal)
    table, rules, batch = FlowTable(), Rules(), []
    for when, frame, link in read_frames(pcap):
        report.add(rules.add(when, frame, link))
        batch += table.add(when, ip_part(frame, link))
        if len(batch) >= 2000:
            report.add(detector.check(batch))
            batch = []
    report.add(detector.check(batch + table.finish()))
    report.close()


def check_live(iface: str, seconds: int, detector: Detector, show_normal: bool) -> None:
    from scapy.utils import RawPcapReader

    dumpcap = shutil.which("dumpcap") or sys.exit("dumpcap not found. Install Wireshark.")
    command = [dumpcap, "-i", iface, "-f", "ip or arp", "-P", "-q", "-w", "-"]
    if seconds:
        command[1:1] = ["-a", f"duration:{seconds}"]
    capture = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    report = Report(OUT or ALERTS / f"{stamp()}.csv", show_normal)
    table, rules, finished, lock = FlowTable(), Rules(), [], threading.Lock()
    done = threading.Event()

    def read():
        try:
            reader = RawPcapReader(capture.stdout)
            for frame, meta in reader:
                when = meta.sec * 1_000_000 + meta.usec
                with lock:
                    finished.extend(rules.add(when, frame, reader.linktype))
                    finished.extend(table.add(when, ip_part(frame, reader.linktype)))
        except EOFError:
            pass
        finally:
            done.set()

    threading.Thread(target=read, daemon=True).start()
    print(f"Watching {iface} for attacks (Ctrl+C to stop). Threshold {detector.threshold:.0%}")
    try:
        while not done.wait(1):
            with lock:
                batch = finished[:] + table.expire(int(time.time() * 1e6), IDLE_SECONDS * 1_000_000)
                finished.clear()
            alerts = [b for b in batch if isinstance(b, dict)]
            report.add(alerts + detector.check([b for b in batch if not isinstance(b, dict)]))
    except KeyboardInterrupt:
        print("\nStopping: checking the last connections (a few seconds)...", flush=True)
    finally:
        capture.terminate()
        try:
            done.wait(5)
            with lock:
                rest = finished + table.finish()
                report.add([b for b in rest if isinstance(b, dict)])
                report.add(detector.check([b for b in rest if not isinstance(b, dict)]))
        except KeyboardInterrupt:
            print("Stopped before the last connections were checked.", flush=True)
        report.close()


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--threshold", type=float, help="confidence needed to raise an alert")
    p.add_argument("--all", action="store_true", help="also print normal flows")
    p.add_argument("--sector", choices=["hospital", "bank", "government"],
                   help="explain each alert for this sector's staff and take the sector's "
                        "safe action (Phases 4 and 5)")
    p.add_argument("--out", type=Path, help="save results to this CSV (default: alerts/...)")
    p.add_argument("--enforce", action="store_true",
                   help="really block in the firewall (needs admin rights); default: dry run")
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("file", help="check a saved .pcap")
    f.add_argument("pcap", type=Path)
    l = sub.add_parser("live", help="check live traffic")
    l.add_argument("-i", "--interface")
    l.add_argument("-s", "--seconds", type=int, default=0)
    args = p.parse_args()

    global OUT
    OUT = args.out
    detector = Detector(args.threshold)
    if args.sector:
        from certin import Drafter
        from explainer import Explainer
        from responder import Responder
        from risk import LockTable, RiskScorer
        Report.explainer = Explainer(args.sector)
        Report.responder = Responder(args.sector, enforce=args.enforce)
        Report.drafter = Drafter(args.sector, Report.explainer)
        if args.cmd == "file":
            print("Checking the locks (Phase 2) for the risk score...", flush=True)
            locks = LockTable.from_file(args.pcap)
        else:
            locks = LockTable.live(args.interface or default_interface())
        Report.scorer = RiskScorer(args.sector, locks)
    elif args.enforce:
        p.error("--enforce needs --sector")
    if args.cmd == "file":
        check_file(args.pcap, detector, args.all)
    else:
        check_live(args.interface or default_interface(), args.seconds, detector, args.all)


if __name__ == "__main__":
    main()
