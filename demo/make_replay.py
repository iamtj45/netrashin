"""Save the guard's full results for the live replay, so judges never wait.

  python demo/make_replay.py                 all recordings, all three sectors
  python demo/make_replay.py --sector bank   one sector

For every recording in replay.ATTACKS and every sector, this runs the real pipeline
(detector.py --sector ...: model + rules, risk, plain message, action in dry run, CERT-In
draft) and saves the results in demo/replay/<sector>/<name>.csv with the drafts next to it.
Each run starts with an empty blocked list, so one recording's actions do not leak into the
next. Everything is test traffic with private 10.0.x.x addresses: safe to publish.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import use_venv  # noqa: E402,F401  (restarts with the project's .venv Python if needed)
import argparse  # noqa: E402
import csv  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402

from replay import ATTACKS, PCAPS, ROOT, SAVED  # noqa: E402

SECTORS = ["hospital", "bank", "government"]
STATE = ROOT / "state" / "blocked.json"


def run(name: str, sector: str) -> tuple[int, int]:
    folder = SAVED / sector
    (folder / "reports").mkdir(parents=True, exist_ok=True)
    out = folder / f"{name}.csv"
    STATE.unlink(missing_ok=True)
    done = subprocess.run([sys.executable, str(ROOT / "detector.py"), "--sector", sector,
                           "--out", str(out), "file", str(PCAPS / f"{name}.pcap")],
                          cwd=ROOT, capture_output=True, text=True, timeout=900)
    if done.returncode:
        raise SystemExit(f"{name} {sector} failed: {(done.stdout + done.stderr)[-400:]}")
    with open(out) as f:
        rows = list(csv.DictReader(f))
    llm = 0
    for r in rows:
        if r["report"] and not r["report"].startswith("("):
            src = ROOT / r["report"]
            if src.is_file():
                dest = folder / "reports" / src.name
                shutil.copy(src, dest)
                r["report"] = str(dest.relative_to(ROOT))
        llm += r["explained_by"] == "llm"
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    attacks = sum(r["attack_type"] != "Normal" for r in rows)
    return attacks, llm


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--sector", choices=SECTORS)
    p.add_argument("names", nargs="*", help="only these recordings (default: all)")
    args = p.parse_args()
    backup = STATE.read_bytes() if STATE.exists() else None
    try:
        for sector in [args.sector] if args.sector else SECTORS:
            for name in args.names or ATTACKS:
                attacks, llm = run(name, sector)
                print(f"{sector:<11} {name:<32} {attacks:>4} alerts, {llm} AI-written messages",
                      flush=True)
                time.sleep(3 if llm else 0)  # stay inside the LLM's per-minute limit
    finally:
        if backup is not None:
            STATE.write_bytes(backup)
        else:
            STATE.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
