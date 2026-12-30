"""Download the raw traffic of a few attacked machines from CSE-CIC-IDS2018 into dataset/raw/.

The full raw traffic is hundreds of GB. We only take the attacked servers (about 0.5 GB),
to check that our live feature numbers match the dataset's numbers (match_features.py).
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
import io
import shutil
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BUCKET = "https://cse-cic-ids2018.s3.amazonaws.com/"
RAW = Path(__file__).resolve().parent / "dataset" / "raw"

SAMPLES = {
    "bruteforce_0214.pcap": ("Wednesday-14-02-2018", "pcap/UCAP172.31.69.25"),
    "dos_0215.pcap": ("Thursday-15-02-2018", "pcap/UCAP172.31.69.25"),
    "web_0222.pcap": ("Thursday-22-02-2018", "pcap/UCAP172.31.69.28"),
    "normal_0214.pcap": ("Wednesday-14-02-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.69.20"),
    # The infiltration victim (documented by the dataset authors as 172.31.69.24)
    "infiltration_0228_part1.pcap": ("Wednesday-28-02-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.69.24- part1"),
    "infiltration_0228_part2.pcap": ("Wednesday-28-02-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.69.24-part2"),
}


class RemoteFile(io.RawIOBase):
    """A file on the web that can be read from any position."""

    def __init__(self, key: str):
        self.url = BUCKET + urllib.parse.quote(key)
        head = urllib.request.Request(self.url, method="HEAD")
        self.size = int(urllib.request.urlopen(head, timeout=30).headers["Content-Length"])
        self.pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = {0: offset, 1: self.pos + offset, 2: self.size + offset}[whence]
        return self.pos

    def readinto(self, buffer):
        if self.pos >= self.size:
            return 0
        end = min(self.pos + len(buffer), self.size) - 1
        request = urllib.request.Request(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
        for attempt in range(5):
            try:
                data = urllib.request.urlopen(request, timeout=60).read()
                break
            except OSError:
                if attempt == 4:
                    raise
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


def fetch(name: str) -> str:
    out = RAW / name
    if out.exists():
        return f"already have {name}"
    day, member = SAMPLES[name]
    remote = RemoteFile(f"Original Network Traffic and Log data/{day}/pcap.zip")
    part = out.with_suffix(".part")
    with zipfile.ZipFile(io.BufferedReader(remote, 8 << 20)) as archive:
        with archive.open(member) as source, open(part, "wb") as target:
            shutil.copyfileobj(source, target, 1 << 20)  # zipfile verifies the checksum
    part.rename(out)
    return f"done {name} ({out.stat().st_size / 1e6:.0f} MB)"


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__,
                            formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    RAW.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(4) as pool:
        for message in pool.map(fetch, SAMPLES):
            print(message, flush=True)
