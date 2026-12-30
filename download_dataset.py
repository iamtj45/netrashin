"""Download the CSE-CIC-IDS2018 CSV files (about 6.9 GB) into dataset/.

Source: the official public bucket of the Canadian Institute for Cybersecurity.
Safe to run again: finished files are skipped and partial ones continue.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
import re
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from pathlib import Path

BUCKET = "https://cse-cic-ids2018.s3.amazonaws.com/"
CONNECTIONS = 24
PIECE = 2 << 20
PREFIX = "Processed Traffic Data for ML Algorithms/"
DATASET = Path(__file__).resolve().parent / "dataset"


def list_files() -> list[tuple[str, int]]:
    url = f"{BUCKET}?list-type=2&prefix={urllib.parse.quote(PREFIX)}"
    xml = urllib.request.urlopen(url, timeout=30).read().decode()
    found = re.findall(r"<Key>(.*?)</Key>.*?<Size>(\d+)</Size>", xml)
    return [(key, int(size)) for key, size in found if key.endswith(".csv")]


def fetch(key: str, start: int, end: int) -> bytes:
    """Bytes start..end (inclusive) of one file, with retries."""
    request = urllib.request.Request(BUCKET + urllib.parse.quote(key),
                                     headers={"Range": f"bytes={start}-{end}"})
    for attempt in range(8):
        try:
            with urllib.request.urlopen(request, timeout=60) as reply:
                data = reply.read()
            if len(data) == end - start + 1:
                return data
        except (OSError, HTTPException) as error:
            print(f"retry {attempt + 1}: {error}", flush=True)
        time.sleep(attempt + 1)
    raise RuntimeError(f"{key}: download failed, run this again to continue")


def download(key: str, size: int, pool: ThreadPoolExecutor) -> None:
    path = DATASET / Path(key).name
    part = path.with_suffix(".part")
    if path.exists() and path.stat().st_size == size:
        print(f"already have {path.name}", flush=True)
        return
    # Each connection to this server is slow, so fetch many pieces at once. Pieces are
    # written in order, so a partial file can always be continued.
    have = part.stat().st_size if part.exists() else 0
    starts = range(have, size, PIECE)
    pieces = pool.map(lambda s: fetch(key, s, min(s + PIECE, size) - 1), starts,
                      buffersize=CONNECTIONS * 2)
    began, done = time.time(), 0
    with open(part, "ab") as out:
        for number, data in enumerate(pieces, 1):
            out.write(data)
            out.flush()
            done += len(data)
            if number % 25 == 0:
                speed = done / (time.time() - began)
                left = (size - have - done) / speed / 60
                print(f"{path.name[:20]} {(have + done) / size:.0%}, {speed / 1e6:.1f} MB/s, "
                      f"about {left:.0f} min left", flush=True)
    if part.stat().st_size != size:
        raise RuntimeError(f"{path.name}: wrong size, delete {part.name} and run again")
    part.rename(path)
    print(f"done {path.name} ({size / 1e6:.0f} MB)", flush=True)


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__,
                            formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    DATASET.mkdir(exist_ok=True)
    with ThreadPoolExecutor(CONNECTIONS) as pool:
        for key, size in sorted(list_files(), key=lambda item: item[1]):
            download(key, size, pool)
    print("All files downloaded.")
