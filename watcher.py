"""Phase 1 watcher: capture network traffic and turn it into flow numbers.

Three commands:
  python watcher.py capture --seconds 30         save live traffic to captures/<time>.pcap
  python watcher.py flows captures/x.pcap        turn a saved .pcap into flows/x.csv
  python watcher.py live --seconds 60            capture live, save .pcap + .csv, and show a
                                                 table of live connections while it runs

Live capture uses dumpcap (comes with Wireshark), so you only need to be in the
`wireshark` group, not root. Flow numbers come from the cicflowmeter library
(the same ~80 features family as CSE-CIC-IDS2018).

Only watch networks you own or have written permission to watch.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
import csv
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import pandas as pd
from scapy.utils import PcapReader, PcapWriter
from cicflowmeter.flow_session import FlowSession

ROOT = Path(__file__).resolve().parent
CAPTURES = ROOT / "captures"
FLOWS = ROOT / "flows"
CAPTURE_FILTER = "ip and (tcp or udp)"  # same filter cicflowmeter uses

# Columns shown in the terminal table (the CSV keeps all features).
SHOW = {
    "src_ip": "src", "src_port": "sport", "dst_ip": "dst", "dst_port": "dport",
    "protocol": "proto", "flow_duration": "duration_s",
    "tot_fwd_pkts": "pkts_out", "tot_bwd_pkts": "pkts_in",
    "totlen_fwd_pkts": "bytes_out", "totlen_bwd_pkts": "bytes_in",
    "flow_pkts_s": "pkts/s",
}
PROTO = {6: "TCP", 17: "UDP"}


# ---------- helpers ----------

def default_interface() -> str:
    """Interface that carries the default route (e.g. eth0)."""
    out = subprocess.run(["ip", "route", "show", "default"],
                         capture_output=True, text=True).stdout.split()
    if "dev" in out:
        return out[out.index("dev") + 1]
    sys.exit("Could not find the default interface; pass one with -i")


def stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def need_dumpcap() -> str:
    path = shutil.which("dumpcap")
    if not path:
        sys.exit("dumpcap not found. Install Wireshark first.")
    return path


class CollectWriter:
    """Writes finished flows to CSV and keeps them in memory for the table."""

    def __init__(self, csv_path: Path):
        self.rows: list[dict] = []
        self.lock = threading.Lock()
        self.file = open(csv_path, "w", newline="")
        self.writer = None

    def write(self, data: dict) -> None:
        with self.lock:
            if self.writer is None:
                self.writer = csv.DictWriter(self.file, fieldnames=list(data))
                self.writer.writeheader()
            self.writer.writerow(data)
            self.file.flush()
            self.rows.append(data)

    def close(self):
        self.file.close()


def new_session(csv_path: Path) -> tuple[FlowSession, CollectWriter]:
    # FlowSession needs an output mode to build its own writer; we swap in ours.
    session = FlowSession(output_mode="url", output="unused")
    writer = CollectWriter(csv_path)
    session.output_writer = writer
    return session, writer


def table(rows: list[dict], limit: int | None = 20) -> str:
    if not rows:
        return "(no flows yet)"
    df = pd.DataFrame(rows)
    df = df[[c for c in SHOW if c in df]].rename(columns=SHOW)
    df["proto"] = df["proto"].map(PROTO).fillna(df["proto"])
    # Python cicflowmeter gives seconds. NOTE for Phase 3: the original Java
    # CICFlowMeter (used for CSE-CIC-IDS2018) gives durations/IATs in microseconds.
    df["duration_s"] = df["duration_s"].astype(float).round(2)
    df["pkts/s"] = df["pkts/s"].astype(float).round(1)
    df = df.sort_values("bytes_out", key=lambda s: s.astype(float) + df["bytes_in"].astype(float),
                        ascending=False)
    if limit:
        df = df.head(limit)
    return df.to_string(index=False)


# ---------- commands ----------

def cmd_capture(args):
    """Save live traffic to a .pcap file."""
    CAPTURES.mkdir(exist_ok=True)
    iface = args.interface or default_interface()
    out = Path(args.output) if args.output else CAPTURES / f"{stamp()}.pcap"
    print(f"Capturing on {iface} for {args.seconds}s -> {out}")
    subprocess.run([need_dumpcap(), "-i", iface, "-f", CAPTURE_FILTER, "-P",
                    "-a", f"duration:{args.seconds}", "-q", "-w", str(out)], check=True)
    print(f"Saved {out} ({out.stat().st_size // 1024} KB)")
    if args.flows:
        pcap_to_flows(out)


def pcap_to_flows(pcap: Path, csv_path: Path | None = None) -> Path:
    FLOWS.mkdir(exist_ok=True)
    csv_path = csv_path or FLOWS / f"{pcap.stem}.csv"
    session, writer = new_session(csv_path)
    # Feed packets ourselves (no wall-clock GC thread, so flows from old files
    # are not cut early). Flows are written when they end or at the end of file.
    n = 0
    with PcapReader(str(pcap)) as reader:
        for pkt in reader:
            session.process(pkt)
            n += 1
    session.flush_flows()
    writer.close()
    print(f"{n} packets -> {len(writer.rows)} flows -> {csv_path}")
    print(table(writer.rows))
    return csv_path


def cmd_flows(args):
    pcap = Path(args.pcap)
    if not pcap.exists():
        sys.exit(f"No such file: {pcap}")
    pcap_to_flows(pcap, Path(args.output) if args.output else None)


def cmd_live(args):
    """Capture live, save .pcap and flow CSV, and refresh a table of connections."""
    CAPTURES.mkdir(exist_ok=True)
    FLOWS.mkdir(exist_ok=True)
    iface = args.interface or default_interface()
    name = stamp()
    pcap_path, csv_path = CAPTURES / f"{name}.pcap", FLOWS / f"{name}.csv"

    cmd = [need_dumpcap(), "-i", iface, "-f", CAPTURE_FILTER, "-P", "-q", "-w", "-"]
    if args.seconds:
        cmd[1:1] = ["-a", f"duration:{args.seconds}"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    session, writer = new_session(csv_path)
    stats = {"packets": 0}
    done = threading.Event()

    def read_packets():
        try:
            with PcapReader(proc.stdout) as reader, PcapWriter(str(pcap_path), sync=True) as saver:
                for pkt in reader:
                    saver.write(pkt)
                    session.process(pkt)
                    stats["packets"] += 1
        except EOFError:
            pass
        finally:
            done.set()

    threading.Thread(target=read_packets, daemon=True).start()
    print(f"Watching {iface} (Ctrl+C to stop) -> {pcap_path.name}, {csv_path.name}")
    start = time.time()
    try:
        while not done.wait(args.refresh):
            session.garbage_collect(time.time())  # write out flows that have ended
            show_live(session, writer, stats, iface, start)
    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()
        done.wait(5)
        session.flush_flows()
        writer.close()
        err = proc.stderr.read().decode().strip()
        if stats["packets"] == 0 and err:
            print(err)

    print(f"\nStopped. {stats['packets']} packets, {len(writer.rows)} flows")
    print(f"  pcap: {pcap_path}\n  flows: {csv_path}\n")
    print(table(writer.rows))


def show_live(session, writer, stats, iface, start):
    with session._lock:
        active = list(session.flows.values())
    rows = [f.get_data() for f in active] + writer.rows
    if sys.stdout.isatty():
        print("\033[2J\033[H", end="")  # clear screen
    print(f"[{iface}] {time.time() - start:5.0f}s | packets {stats['packets']} | "
          f"active flows {len(active)} | finished flows {len(writer.rows)}")
    print(table(rows))
    print()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("capture", help="save live traffic to a .pcap")
    c.add_argument("-i", "--interface")
    c.add_argument("-s", "--seconds", type=int, default=30)
    c.add_argument("-o", "--output")
    c.add_argument("--flows", action="store_true", help="also convert to flows afterwards")
    c.set_defaults(func=cmd_capture)

    f = sub.add_parser("flows", help="turn a .pcap into a flow CSV")
    f.add_argument("pcap")
    f.add_argument("-o", "--output")
    f.set_defaults(func=cmd_flows)

    l = sub.add_parser("live", help="capture live and show a table of connections")
    l.add_argument("-i", "--interface")
    l.add_argument("-s", "--seconds", type=int, default=0, help="stop after N seconds (0 = until Ctrl+C)")
    l.add_argument("-r", "--refresh", type=float, default=5, help="table refresh interval in seconds")
    l.set_defaults(func=cmd_live)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
