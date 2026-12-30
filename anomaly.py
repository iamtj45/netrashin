"""Layer 3: the "unusual traffic" detector. Learns what normal looks like on YOUR network.

  python anomaly.py learn captures/*.pcap     learn normal traffic from your own captures
  python anomaly.py evaluate                  honest test on the dataset's infiltration days

The model (LightGBM) only knows attacks it was trained on, and the rules only know the
patterns we wrote. This detector knows neither: it learns the normal traffic of the
network it watches (Isolation Forest), then flags connections that look very different.
That is how brand-new attacks, and infected machines (infiltration), can still be noticed.

Saved to models/normal_baseline.pkl.

RESULT (23 Dec 2026): NOT USED by detector.py. Learning normal traffic from 200,000 dataset
flows and judging one connection at a time, it flagged 0.11% of normal flows and almost no
attacks (Botnet 0.0%, Brute force 0.0%, DDoS 0.3%, DoS 0.0%, Infiltration 0.1%, Web 0.0%).
Single attack connections look like normal short connections; attacks show up in patterns
across many connections, which rules.py checks. Kept as a documented experiment.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from features import flows_from_pcap

ROOT = Path(__file__).resolve().parent
BASELINE = ROOT / "models" / "normal_baseline.pkl"
FALSE_ALARM_BUDGET = 0.001  # flag at most 0.1% of normal connections as unusual
THREADS = 8


def numbers(frame: pd.DataFrame) -> np.ndarray:
    """Squash big ranges (bytes, microseconds) so no single feature dominates."""
    values = frame.to_numpy(dtype=float)
    return np.sign(values) * np.log1p(np.abs(values))


def fit(normal: pd.DataFrame, features: list[str]) -> dict:
    x = numbers(normal[features])
    forest = IsolationForest(n_estimators=300, max_samples=min(4096, len(x)),
                             random_state=42, n_jobs=THREADS).fit(x)
    scores = -forest.score_samples(x)  # higher = more unusual
    return {"forest": forest, "features": features,
            "limit": float(np.quantile(scores, 1 - FALSE_ALARM_BUDGET)),
            "median": np.median(x, axis=0),
            "spread": np.subtract(*np.percentile(x, [75, 25], axis=0)) + 1e-6,
            "flows": len(x)}


def score(baseline: dict, frame: pd.DataFrame) -> tuple[np.ndarray, list[str]]:
    """Unusual-ness of each flow, and the 3 features furthest from normal."""
    x = numbers(frame[baseline["features"]])
    scores = -baseline["forest"].score_samples(x)
    distance = np.abs(x - baseline["median"]) / baseline["spread"]
    names = np.array(baseline["features"])
    reasons = [", ".join(names[np.argsort(-row)[:3]]) for row in distance]
    return scores, reasons


def model_features() -> list[str]:
    import json
    return json.loads((ROOT / "models" / "attack_model.json").read_text())["features"]


def learn(pcaps: list[Path]) -> None:
    rows = []
    for pcap in pcaps:
        flows = [f for f in flows_from_pcap(pcap) if f.carries_data]
        rows += [f.features() for f in flows]
        print(f"{pcap.name}: {len(flows):,} connections")
    if len(rows) < 500:
        sys.exit("Need at least 500 normal connections; capture more normal traffic first.")
    baseline = fit(pd.DataFrame(rows), model_features())
    BASELINE.write_bytes(pickle.dumps(baseline))
    print(f"Learned normal traffic from {baseline['flows']:,} connections -> {BASELINE}")


def evaluate() -> None:
    """Learn the morning's normal traffic, then check the rest of the day."""
    features = model_features()
    for day in ["Wednesday-28-02-2018", "Thursday-01-03-2018"]:
        data = pd.read_csv(ROOT / "dataset" / f"{day}_TrafficForML_CICFlowMeter.csv",
                           usecols=[*features, "Timestamp", "Label"], low_memory=False)
        data = data[data["Label"] != "Label"]
        data[features] = data[features].apply(pd.to_numeric, errors="coerce")
        data = data.replace([np.inf, -np.inf], np.nan).dropna()
        data = data[data["Tot Fwd Pkts"] + data["Tot Bwd Pkts"] > 1]
        when = pd.to_datetime(data["Timestamp"], format="%d/%m/%Y %H:%M:%S")
        first_attack = when[data["Label"] != "Benign"].min()
        learn_part = data[(when < first_attack) & (data["Label"] == "Benign")]
        rest = data[when >= first_attack]
        baseline = fit(learn_part, features)
        scores, _ = score(baseline, rest)
        unusual = scores > baseline["limit"]
        benign = (rest["Label"] == "Benign").to_numpy()
        print(f"{day}: learned from {len(learn_part):,} normal flows before the first attack "
              f"({first_attack:%H:%M}); then checked {len(rest):,} flows")
        print(f"  infiltration flows flagged as unusual: {unusual[~benign].mean():.1%} "
              f"of {(~benign).sum():,}")
        print(f"  normal flows flagged as unusual:       {unusual[benign].mean():.2%} "
              f"of {benign.sum():,}")
        # Per machine: an infected machine usually makes many unusual connections.
        print()


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    l = sub.add_parser("learn", help="learn normal traffic from your captures")
    l.add_argument("pcaps", nargs="+", type=Path)
    sub.add_parser("evaluate", help="test on the dataset's infiltration days")
    args = p.parse_args()
    learn(args.pcaps) if args.cmd == "learn" else evaluate()


if __name__ == "__main__":
    main()
