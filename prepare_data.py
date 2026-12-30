"""Clean the CSE-CIC-IDS2018 CSV files and save them as dataset/clean.pkl.

Steps (from the project plan):
  - remove repeated header rows, empty rows and rows with infinite values
  - keep only behaviour: no IP addresses, no time stamps, no port numbers
  - group the labels into clear classes
  - remove duplicate rows, so the same row can never be in both training and test
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
DATASET = ROOT / "dataset"
CLEAN = DATASET / "clean.pkl"

LABELS = {
    "Benign": "Normal",
    "FTP-BruteForce": "Brute force", "SSH-Bruteforce": "Brute force",
    "DoS attacks-GoldenEye": "DoS", "DoS attacks-Slowloris": "DoS",
    "DoS attacks-SlowHTTPTest": "DoS", "DoS attacks-Hulk": "DoS",
    "DDoS attacks-LOIC-HTTP": "DDoS", "DDOS attack-LOIC-UDP": "DDoS",
    "DDOS attack-HOIC": "DDoS",
    "Brute Force -Web": "Web attack", "Brute Force -XSS": "Web attack",
    "SQL Injection": "Web attack",
    "Bot": "Botnet",
    "Infilteration": "Infiltration", "Infiltration": "Infiltration",
}

# Every number features.py can produce from live traffic. Port numbers are left out on
# purpose: in this dataset the port alone almost gives the answer away.
CANDIDATES = [
    "Protocol", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts",
    "TotLen Bwd Pkts", "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Fwd Pkt Len Mean",
    "Fwd Pkt Len Std", "Bwd Pkt Len Max", "Bwd Pkt Len Min", "Bwd Pkt Len Mean",
    "Bwd Pkt Len Std", "Flow Byts/s", "Flow Pkts/s", "Flow IAT Mean", "Flow IAT Std",
    "Flow IAT Max", "Flow IAT Min", "Fwd IAT Tot", "Fwd IAT Mean", "Fwd IAT Std",
    "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std",
    "Bwd IAT Max", "Bwd IAT Min", "Fwd Header Len", "Bwd Header Len", "Fwd Pkts/s",
    "Bwd Pkts/s", "Pkt Len Min", "Pkt Len Max", "Pkt Len Mean", "Pkt Len Std",
    "Pkt Len Var", "FIN Flag Cnt", "SYN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt",
    "ACK Flag Cnt", "URG Flag Cnt", "Down/Up Ratio", "Pkt Size Avg",
    "Fwd Act Data Pkts", "Fwd Seg Size Min", "Init Fwd Win Byts", "Init Bwd Win Byts",
]


def clean(path: Path) -> tuple[pd.DataFrame, str]:
    frame = pd.read_csv(path, usecols=[*CANDIDATES, "Label"], dtype=str)
    total = len(frame)
    frame = frame[frame["Label"] != "Label"]  # header rows repeated inside the file
    unknown = set(frame["Label"].dropna()) - set(LABELS)
    if unknown:
        raise ValueError(f"{path.name}: unknown labels {unknown}")
    kinds = frame["Label"]
    numbers = frame[CANDIDATES].apply(pd.to_numeric, errors="coerce").astype("float64")
    numbers = numbers.replace([np.inf, -np.inf], np.nan)
    # A negative duration is impossible; it comes from broken clocks in the raw data.
    good = numbers.notna().all(axis=1) & kinds.notna() & (numbers["Flow Duration"] >= 0)
    numbers = numbers[good].astype("float32")
    numbers["attack"] = kinds[good]
    before = len(numbers)
    numbers = numbers.drop_duplicates()
    return numbers, (f"{path.name[:20]:<20} {total:>10,} rows, {total - before:>7,} bad, "
                     f"{before - len(numbers):>9,} duplicates, {len(numbers):>9,} kept")


def main():
    argparse.ArgumentParser(description=__doc__,
                            formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    files = sorted(DATASET.glob("*_TrafficForML_CICFlowMeter.csv"))
    if len(files) != 10:
        raise SystemExit(f"Expected 10 CSV files, found {len(files)}. Run download_dataset.py")
    with ProcessPoolExecutor(5) as pool:
        results = list(pool.map(clean, files))
    for _, note in results:
        print(note)
    data = pd.concat([frame for frame, _ in results], ignore_index=True)
    before = len(data)
    data = data.drop_duplicates(ignore_index=True)
    print(f"{before - len(data):,} more duplicates across days")

    # Some flows have identical numbers but different labels. No model can get all of these
    # right. We keep them, because removing them would make our score look better than it is.
    clash = data.duplicated(CANDIDATES, keep=False)
    print(f"{clash.sum():,} rows share their numbers with a row of another label (kept)")

    data["attack"] = data["attack"].astype("category")
    data["class"] = data["attack"].astype(str).map(LABELS).astype("category")
    data.to_pickle(CLEAN)
    print(f"\nSaved {len(data):,} rows to {CLEAN}\n")
    print(data.groupby(["class", "attack"], observed=True).size().to_string())


if __name__ == "__main__":
    main()
