"""Read pcap/pcapng files, write pcap files and decode Ethernet/IPv4/TCP/UDP.

Standard library only, on purpose: the sensor should carry as little third-party code as possible.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


@dataclass(slots=True)
class Packet:
    ts: float
    src_mac: str
    dst_mac: str
    src: str
    dst: str
    transport: str  # "tcp" or "udp"
    sport: int
    dport: int
    flags: int  # TCP flags; 0 for UDP
    payload: bytes


def read_frames(path: str | Path) -> Iterator[tuple[float, int, bytes]]:
    """Yield (timestamp, linktype, frame) for every record in a pcap or pcapng file."""
    with open(path, "rb") as f:
        head = f.read(4)
        if head in _PCAP_MAGIC:
            yield from _read_pcap(f, head)
        elif head == _PCAPNG_SHB:
            yield from _read_pcapng(f)
        else:
            raise ValueError(f"{path}: not a pcap or pcapng file")


def _read_pcap(f: BinaryIO, magic: bytes) -> Iterator[tuple[float, int, bytes]]:
    endian, scale = _PCAP_MAGIC[magic]
    header = f.read(20)
    if len(header) < 20:
        return
    linktype = struct.unpack(endian + "HHiIII", header)[5] & 0xFFFF
    record = struct.Struct(endian + "IIII")
    while True:
        rec = f.read(16)
        if len(rec) < 16:
            return
        sec, frac, incl_len, _ = record.unpack(rec)
        data = f.read(incl_len)
        if len(data) < incl_len:
            return
        yield sec + frac * scale, linktype, data


def _read_pcapng(f: BinaryIO) -> Iterator[tuple[float, int, bytes]]:
    endian = "<"
    interfaces: list[tuple[int, float]] = []
    block_type = _PCAPNG_SHB
    while True:
        raw_len = f.read(4)
        if len(block_type) < 4 or len(raw_len) < 4:
            return
        if block_type == _PCAPNG_SHB:
            bom = f.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        total = struct.unpack(endian + "I", raw_len)[0]
        body = f.read(total - 12 - (4 if block_type == _PCAPNG_SHB else 0))
        f.read(4)  # trailing block length
        btype = struct.unpack(endian + "I", block_type)[0]
        if btype == 1:  # Interface Description Block
            interfaces.append((struct.unpack(endian + "H", body[:2])[0], _tsresol(body[8:], endian)))
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet Block
            if_id, ts_hi, ts_lo, cap_len, _ = struct.unpack(endian + "IIIII", body[:20])
            if if_id < len(interfaces):
                linktype, res = interfaces[if_id]
                yield ((ts_hi << 32) | ts_lo) * res, linktype, body[20 : 20 + cap_len]
        elif btype == 3 and interfaces and len(body) >= 4:  # Simple Packet Block: no timestamp
            orig_len = struct.unpack(endian + "I", body[:4])[0]
            yield 0.0, interfaces[0][0], body[4 : 4 + orig_len]
        block_type = f.read(4)


def _tsresol(options: bytes, endian: str) -> float:
    i = 0
    while i + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[i : i + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = options[i + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0**-v
        i += 4 + length + (-length % 4)
    return 1e-6


def decode(ts: float, linktype: int, frame: bytes) -> Packet | None:
    """Decode a link-layer frame down to TCP/UDP. Returns None for anything else."""
    src_mac = dst_mac = ""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        dst_mac, src_mac = frame[0:6].hex(":"), frame[6:12].hex(":")
        etype, off = struct.unpack("!H", frame[12:14])[0], 14
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:  # VLAN tags
            etype, off = struct.unpack("!H", frame[off + 2 : off + 4])[0], off + 4
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        etype, off = struct.unpack("!H", frame[14:16])[0], 16
    elif linktype == LINKTYPE_RAW:
        etype, off = 0x0800, 0
    else:
        return None
    if etype != 0x0800:
        return None

    ip = frame[off:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    total_len = struct.unpack("!H", ip[2:4])[0]
    if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:  # not the first fragment
        return None
    proto = ip[9]
    src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
    seg = ip[ihl:total_len] if total_len >= ihl else ip[ihl:]

    if proto == 6 and len(seg) >= 20:
        sport, dport = struct.unpack("!HH", seg[:4])
        doff = (seg[12] >> 4) * 4
        return Packet(ts, src_mac, dst_mac, src, dst, "tcp", sport, dport, seg[13], bytes(seg[doff:]))
    if proto == 17 and len(seg) >= 8:
        sport, dport, length = struct.unpack("!HHH", seg[:6])
        return Packet(ts, src_mac, dst_mac, src, dst, "udp", sport, dport, 0, bytes(seg[8:length]))
    return None


class PcapWriter:
    """Write Ethernet frames to a classic pcap file (microsecond timestamps)."""

    def __init__(self, path: str | Path):
        self._f = open(path, "wb")
        self._f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))

    def write(self, ts: float, frame: bytes) -> None:
        sec = int(ts)
        usec = min(int(round((ts - sec) * 1e6)), 999_999)
        self._f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)

    def close(self) -> None:
        self._f.close()

    def __enter__(self) -> PcapWriter:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
