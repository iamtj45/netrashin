"""Check that features.py gives the same numbers as the CSE-CIC-IDS2018 CSV files.

We rebuild flows from the dataset's own raw traffic (dataset/raw/*.pcap), find the same
flows in the official CSV for that day, and compare every feature.

Writes models/feature_match.csv and prints a summary.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

from features import flows_from_pcap

ROOT = Path(__file__).resolve().parent
RAW, DATASET, MODELS = ROOT / "dataset" / "raw", ROOT / "dataset", ROOT / "models"
DAY_CSV = {
    "bruteforce_0214": "Wednesday-14-02-2018", "normal_0214": "Wednesday-14-02-2018",
    "dos_0215": "Thursday-15-02-2018", "web_0222": "Thursday-22-02-2018",
}
# Together these identify a flow almost uniquely (duration is in microseconds).
KEY = ["Dst Port", "Protocol", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts"]


def rebuild(pcap: Path) -> pd.DataFrame:
    """Our numbers for every flow in a raw capture (cached, as big files take a while)."""
    cache = pcap.with_suffix(".features.pkl")
    code = ROOT / "features.py"
    if cache.exists() and cache.stat().st_mtime > max(code.stat().st_mtime, pcap.stat().st_mtime):
        return pd.read_pickle(cache)
    frame = pd.DataFrame([{"start": f.start, "Dst Port": f.dport, **f.features()}
                          for f in flows_from_pcap(pcap)])
    frame.to_pickle(cache)
    return frame


def compare(name: str) -> tuple[pd.DataFrame | None, str]:
    ours = rebuild(RAW / f"{name}.pcap")
    theirs = pd.read_csv(DATASET / f"{DAY_CSV[name]}_TrafficForML_CICFlowMeter.csv",
                         low_memory=False)
    theirs = theirs[theirs["Dst Port"] != "Dst Port"]  # repeated header rows
    for column in theirs.columns.difference(["Label", "Timestamp"]):
        theirs[column] = pd.to_numeric(theirs[column], errors="coerce")

    ours_once = ours.drop_duplicates(KEY, keep=False)
    theirs_once = theirs.drop_duplicates(KEY, keep=False)
    both = ours_once.merge(theirs_once, on=KEY, suffixes=("_ours", "_theirs"))
    note = (f"{name}: {len(ours):,} flows rebuilt, {len(ours_once):,} unique, "
            f"{len(both):,} found in the dataset ({len(both) / max(len(ours_once), 1):.0%}); "
            f"labels {both['Label'].value_counts().to_dict()}")

    if len(both) < 0.5 * len(ours_once):
        # The released CSVs do not include every machine; the few hits are chance matches.
        return None, note + " -> machine is not in the CSV, skipped"

    rows = []
    for feature in ours.columns.difference([*KEY, "start"]):
        a, b = both[f"{feature}_ours"].astype(float), both[f"{feature}_theirs"].astype(float)
        close = np.isclose(a, b, rtol=0.01, atol=0.51)
        rows.append({"feature": feature, "sample": name, "same": close.mean()})
    return pd.DataFrame(rows), note


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("samples", nargs="*", choices=[[], *DAY_CSV], metavar="sample",
                        help=f"raw samples to compare (default: all downloaded): {', '.join(DAY_CSV)}")
    names = parser.parse_args().samples or [n for n in DAY_CSV if (RAW / f"{n}.pcap").exists()]
    with ProcessPoolExecutor(4) as pool:
        results = list(pool.map(compare, names))
    for _, note in results:
        print(note)
    table = pd.concat([r for r, _ in results if r is not None]).pivot(index="feature", columns="sample", values="same")
    table["worst"] = table.min(axis=1)
    table = table.sort_values("worst")
    MODELS.mkdir(exist_ok=True)
    table.to_csv(MODELS / "feature_match.csv")
    print("\nShare of flows where our number equals the dataset's (1.00 = always):")
    print(table.round(3).to_string())


if __name__ == "__main__":
    main()
