"""Compare what each sector does with the same attacks.

Reads alerts/sector_compare/<capture>_<sector>.csv (made by replaying the same captures with
detector.py --sector ...) and writes attack_lab/sector_comparison.md.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import use_venv  # noqa: E402,F401  (re-runs with .venv python)

import csv  # noqa: E402
from collections import defaultdict  # noqa: E402
FOLDER = ROOT / "alerts" / "sector_compare"
SECTORS = ["hospital", "bank", "government"]
CAPTURES = {
    "live_lab": "Live attacks on this machine (from 127.0.0.1)",
    "syn_flood_ddos": "SYN flood from 200 outside senders (DDoS)",
    "arp_spoof": "ARP spoofing of the gateway",
    "telnet_scan_mirai": "Mirai-style bots scanning Telnet",
    "lateral_movement": "Intruder spreading to 15 inside machines",
}


def summary(rows: list[dict]) -> dict[str, dict]:
    """Per attack type: count, highest risk, and the distinct actions with their status."""
    out: dict[str, dict] = defaultdict(lambda: {"n": 0, "risk": 0, "actions": defaultdict(int)})
    for r in rows:
        if r["attack_type"] == "Normal":
            continue
        s = out[r["attack_type"]]
        s["n"] += 1
        s["risk"] = max(s["risk"], int(float(r["risk"] or 0)))
        action = r.get("action") or "-"
        status = r.get("action_status") or "-"
        if action not in ("", "-"):
            s["actions"][f"{action} [{status}]"] += 1
    return out


PRETEND = "10.0.0.99"  # stands in for 127.0.0.1, which the safety rule never touches
KINDS = {"SYN flood": "syn_flood", "UDP flood": "udp_flood", "ICMP flood": "icmp_flood",
         "Ping flood": "icmp_flood"}


def what_if(sector: str, rows: list[dict]) -> list[dict]:
    """The live alerts again, as if the attacker were another machine on the network.

    Runs the real Responder (dry run) with a throwaway blocked list, so state/ is not touched.
    """
    import tempfile
    import responder
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        r = responder.Responder(sector, enforce=False)
        r.blocklist = responder.BlockList(Path(tmp) / "blocked.json")
        for row in rows:
            if row["attack_type"] == "Normal":
                continue
            alert = dict(row, client=row["client"].replace("127.0.0.1", PRETEND),
                         rule=next((k for p, k in KINDS.items() if row["reasons"].startswith(p)),
                                   "other" if row["found_by"] == "rule" else ""))
            alert["server"] = alert["server"].replace("127.0.0.1", "10.0.0.5") \
                                             .replace("127.0.0.77", "10.0.0.5")
            out.append(dict(row, **r.decide(alert)))
    return out


def main():
    lines = ["# Same attacks, three sectors (dry run, nothing really blocked)", "",
             "Live attacks came from this machine (127.0.0.1), which the safety rule never "
             "blocks, so they show as 'watch'. The second table replays the same alerts as if "
             f"they came from another machine ({PRETEND}).", ""]
    live = {}
    for sector in SECTORS:
        path = FOLDER / f"live_lab_{sector}.csv"
        if path.exists():
            with open(path) as f:
                live[sector] = summary(what_if(sector, list(csv.DictReader(f))))
    extra = {"live_lab_whatif": ("Same live attacks, as if from another machine "
                                 f"({PRETEND})", live)}
    order = list(CAPTURES)
    order.insert(1, "live_lab_whatif")
    for capture in order:
        if capture in extra:
            title, data = extra[capture]
        else:
            title, data = CAPTURES[capture], {}
            for sector in SECTORS:
                path = FOLDER / f"{capture}_{sector}.csv"
                if path.exists():
                    with open(path) as f:
                        data[sector] = summary(list(csv.DictReader(f)))
        if not data:
            continue
        lines += [f"## {title}", "",
                  "| Attack type | " + " | ".join(s.title() for s in SECTORS) + " |",
                  "|---|" + "---|" * len(SECTORS)]
        types = sorted({t for d in data.values() for t in d})
        for t in types:
            cells = []
            for sector in SECTORS:
                s = data.get(sector, {}).get(t)
                if not s:
                    cells.append("-")
                    continue
                acts = "; ".join(f"{a} ×{n}" for a, n in sorted(s["actions"].items(),
                                                                key=lambda x: -x[1])[:3]) or "no action"
                cells.append(f"risk {s['risk']}, {s['n']} alerts: {acts}")
            lines.append(f"| {t} | " + " | ".join(cells) + " |")
        lines.append("")
    out = ROOT / "attack_lab" / "sector_comparison.md"
    out.write_text("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
