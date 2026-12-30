"""Turn packets into the same flow numbers that CSE-CIC-IDS2018 uses.

The pip package `cicflowmeter` measures things differently from the original Java tool
that made the dataset (sizes include headers, seconds instead of microseconds, flows are
cut at other points). A model trained on the dataset would misread those numbers, so this
file follows the dataset's rules. match_features.py checks the result against the dataset.

The dataset's rules:
  - a flow is one connection; "Fwd" is the direction of its first packet
  - a flow ends at the first FIN packet, or 120 seconds after it started
  - flows with a single packet are ignored
  - sizes are payload only, header length is the TCP/UDP header, times are microseconds
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import math
import struct
from pathlib import Path
from typing import Iterator

FLOW_TIMEOUT = 120_000_000  # microseconds
WIRE_MTU = 1500             # largest IP packet on a normal (Ethernet) network
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
TCP, UDP = 6, 17


def stats(values: list) -> tuple[float, float, float, float, float]:
    """total, mean, sample standard deviation, max, min"""
    n = len(values)
    if n == 0:
        return 0, 0, 0, 0, 0
    total = sum(values)
    mean = total / n
    std = math.sqrt(sum((v - mean) ** 2 for v in values) / (n - 1)) if n > 1 else 0
    return total, mean, std, max(values), min(values)


class Flow:
    __slots__ = ("src", "sport", "dst", "dport", "proto", "start", "last",
                 "times", "sizes", "headers", "flags", "windows")

    def __init__(self, src, sport, dst, dport, proto, time):
        self.src, self.sport, self.dst, self.dport = src, sport, dst, dport
        self.proto, self.start, self.last = proto, time, time
        # One list per direction: [forward, backward]
        self.times = ([], [])
        self.sizes = ([], [])
        self.headers = ([], [])
        self.flags = ([], [])
        self.windows = ([], [])

    def add(self, time, src, sport, size, header, flags, window):
        way = 0 if (src == self.src and sport == self.sport) else 1
        self.times[way].append(time)
        self.sizes[way].append(size)
        self.headers[way].append(header)
        self.flags[way].append(flags)
        self.windows[way].append(window)
        self.last = max(self.last, time)

    @property
    def carries_data(self) -> bool:
        return any(self.sizes[0]) or any(self.sizes[1])

    @property
    def packets(self) -> int:
        return len(self.times[0]) + len(self.times[1])

    def features(self) -> dict:
        """Flow numbers, named as in the dataset's CSV files."""
        fwd, bwd = self.sizes
        n_fwd, n_bwd = len(fwd), len(bwd)
        duration = self.last - self.start
        seconds = duration / 1e6

        times = sorted(self.times[0] + self.times[1])
        gaps = [b - a for a, b in zip(times, times[1:])]
        fwd_gaps = [b - a for a, b in zip(self.times[0], self.times[0][1:])]
        bwd_gaps = [b - a for a, b in zip(self.times[1], self.times[1][1:])]

        fwd_total, fwd_mean, fwd_std, fwd_max, fwd_min = stats(fwd)
        bwd_total, bwd_mean, bwd_std, bwd_max, bwd_min = stats(bwd)
        # The original tool counts the first packet twice in these five numbers.
        _, mean, std, largest, smallest = stats([fwd[0], *fwd, *bwd])
        _, iat_mean, iat_std, iat_max, iat_min = stats(gaps)
        f_tot, f_mean, f_std, f_max, f_min = stats(fwd_gaps)
        b_tot, b_mean, b_std, b_max, b_min = stats(bwd_gaps)
        total = fwd_total + bwd_total
        all_flags = self.flags[0] + self.flags[1]

        def seen(flag):
            return int(any(f & flag for f in all_flags))

        def rate(amount):
            return amount / seconds if seconds else 0

        return {
            "Protocol": self.proto,
            "Flow Duration": duration,
            "Tot Fwd Pkts": n_fwd, "Tot Bwd Pkts": n_bwd,
            "TotLen Fwd Pkts": fwd_total, "TotLen Bwd Pkts": bwd_total,
            "Fwd Pkt Len Max": fwd_max, "Fwd Pkt Len Min": fwd_min,
            "Fwd Pkt Len Mean": fwd_mean, "Fwd Pkt Len Std": fwd_std,
            "Bwd Pkt Len Max": bwd_max, "Bwd Pkt Len Min": bwd_min,
            "Bwd Pkt Len Mean": bwd_mean, "Bwd Pkt Len Std": bwd_std,
            "Flow Byts/s": rate(total), "Flow Pkts/s": rate(n_fwd + n_bwd),
            "Flow IAT Mean": iat_mean, "Flow IAT Std": iat_std,
            "Flow IAT Max": iat_max, "Flow IAT Min": iat_min,
            "Fwd IAT Tot": f_tot, "Fwd IAT Mean": f_mean, "Fwd IAT Std": f_std,
            "Fwd IAT Max": f_max, "Fwd IAT Min": f_min,
            "Bwd IAT Tot": b_tot, "Bwd IAT Mean": b_mean, "Bwd IAT Std": b_std,
            "Bwd IAT Max": b_max, "Bwd IAT Min": b_min,
            "Fwd Header Len": sum(self.headers[0]), "Bwd Header Len": sum(self.headers[1]),
            "Fwd Pkts/s": rate(n_fwd), "Bwd Pkts/s": rate(n_bwd),
            "Pkt Len Min": smallest, "Pkt Len Max": largest,
            "Pkt Len Mean": mean, "Pkt Len Std": std, "Pkt Len Var": std ** 2,
            "FIN Flag Cnt": seen(FIN), "SYN Flag Cnt": seen(SYN), "RST Flag Cnt": seen(RST),
            "PSH Flag Cnt": seen(PSH), "ACK Flag Cnt": seen(ACK), "URG Flag Cnt": seen(URG),
            "Down/Up Ratio": n_bwd // n_fwd,
            "Pkt Size Avg": total / (n_fwd + n_bwd),
            "Fwd Act Data Pkts": sum(1 for s in fwd[1:] if s > 0),
            "Fwd Seg Size Min": min(self.headers[0]),
            "Init Fwd Win Byts": self.windows[0][0],
            "Init Bwd Win Byts": self.windows[1][0] if n_bwd else -1,
        }


class FlowTable:
    """Feed it packets; it hands back flows as they finish."""

    def __init__(self):
        self.flows: dict[tuple, Flow] = {}

    def add(self, time: int, ip: bytes) -> list[Flow]:
        """time in microseconds, ip = packet bytes starting at the IPv4 header."""
        if len(ip) < 28 or ip[0] >> 4 != 4:
            return []
        proto = ip[9]
        if proto not in (TCP, UDP) or struct.unpack_from("!H", ip, 6)[0] & 0x1FFF:
            return []
        ip_header = (ip[0] & 15) * 4
        # Offloading network cards can report length 0; fall back to the captured size.
        ip_length = struct.unpack_from("!H", ip, 2)[0] or len(ip)
        src, dst = ip[12:16], ip[16:20]
        if len(ip) < ip_header + (20 if proto == TCP else 8):
            return []
        sport, dport = struct.unpack_from("!HH", ip, ip_header)
        if proto == TCP:
            header = (ip[ip_header + 12] >> 4) * 4
            flags = ip[ip_header + 13]
            window = struct.unpack_from("!H", ip, ip_header + 14)[0]
        else:
            header, flags, window = 8, 0, -1
        size = max(ip_length - ip_header - header, 0)

        a, b = (src, sport), (dst, dport)
        key = (proto, a, b) if a < b else (proto, b, a)
        done = []
        flow = self.flows.get(key)
        if flow and time - flow.start > FLOW_TIMEOUT:
            done.append(self.flows.pop(key))
            flow = None
        if flow is None:
            flow = self.flows[key] = Flow(src, sport, dst, dport, proto, time)
        if proto == TCP and ip_length > WIRE_MTU:
            # The network card merged several packets into one before we saw it
            # (offloading). Split it back into wire-sized packets, as the dataset saw them.
            piece = WIRE_MTU - ip_header - header
            for offset in range(0, size, piece):
                last = offset + piece >= size
                flow.add(time, src, sport, min(piece, size - offset), header,
                         flags if last else flags & ~(FIN | PSH), window)
        else:
            flow.add(time, src, sport, size, header, flags, window)
        if flags & FIN:
            done.append(self.flows.pop(key))
        return [f for f in done if f.packets > 1]

    def expire(self, now: int, idle: int = FLOW_TIMEOUT) -> list[Flow]:
        """Finish flows that are too old, or quiet for `idle` microseconds."""
        old = [k for k, f in self.flows.items()
               if now - f.start > FLOW_TIMEOUT or now - f.last > idle]
        return [f for f in map(self.flows.pop, old) if f.packets > 1]

    def finish(self) -> list[Flow]:
        flows = [f for f in self.flows.values() if f.packets > 1]
        self.flows.clear()
        return flows


# How many bytes come before the IP header, by pcap link type.
LINK_ETHERNET, LINK_RAW, LINK_LINUX_SLL = 1, 101, 113


def ip_part(frame: bytes, link: int) -> bytes:
    if link == LINK_ETHERNET:
        kind = frame[12:14]
        if kind == b"\x81\x00":  # VLAN tag
            return frame[18:] if frame[16:18] == b"\x08\x00" else b""
        return frame[14:] if kind == b"\x08\x00" else b""
    if link == LINK_LINUX_SLL:
        return frame[16:] if frame[14:16] == b"\x08\x00" else b""
    return frame


def read_frames(path: Path) -> Iterator[tuple[int, bytes, int]]:
    """(time in microseconds, raw frame, link type) for every packet in a .pcap/.pcapng."""
    from scapy.utils import RawPcapReader, RawPcapNgReader

    with RawPcapReader(str(path)) as reader:
        ng = isinstance(reader, RawPcapNgReader)
        for frame, meta in reader:
            if ng:
                ticks = (meta.tshigh << 32) | meta.tslow
                yield ticks * 1_000_000 // meta.tsresol, frame, meta.linktype
            else:
                usec = meta.usec // 1000 if reader.nano else meta.usec
                yield meta.sec * 1_000_000 + usec, frame, reader.linktype


def read_pcap(path: Path) -> Iterator[tuple[int, bytes]]:
    """(time in microseconds, IP packet) for every packet in a .pcap or .pcapng file."""
    for time, frame, link in read_frames(path):
        yield time, ip_part(frame, link)


def flows_from_pcap(path: Path) -> Iterator[Flow]:
    table = FlowTable()
    for time, ip in read_pcap(path):
        yield from table.add(time, ip)
    yield from table.finish()
