import struct

from smallgrid.lab import Lab, mb_read
from smallgrid.pcap import decode, read_frames


def _frame() -> tuple[float, bytes]:
    lab = Lab(seed=1)
    lab.tcp("10.0.0.1", "10.0.0.2", 502).open(1000.0).exchange(1000.5, mb_read(1, 1, 0, 2))
    return sorted(lab.frames)[-1]


def test_pcap_roundtrip(tmp_path):
    lab = Lab(seed=1)
    lab.tcp("10.0.0.1", "10.0.0.2", 502).open(1000.0).exchange(1000.5, mb_read(1, 1, 0, 2))
    lab.save(tmp_path / "x.pcap")
    frames = list(read_frames(tmp_path / "x.pcap"))
    assert len(frames) == 4
    p = decode(*frames[-1])
    assert (p.src, p.dst, p.dport, p.transport) == ("10.0.0.1", "10.0.0.2", 502, "tcp")
    assert p.payload == mb_read(1, 1, 0, 2)
    assert abs(p.ts - 1000.5) < 1e-6


def _block(btype: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    length = 12 + len(body)
    return struct.pack("<II", btype, length) + body + struct.pack("<I", length)


def test_pcapng_with_nanosecond_resolution(tmp_path):
    ts, frame = _frame()
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    tsresol = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)
    idb = _block(1, struct.pack("<HHI", 1, 0, 65535) + tsresol)
    ticks = int(ts * 1e9)
    epb = _block(6, struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame)) + frame)
    path = tmp_path / "x.pcapng"
    path.write_bytes(shb + idb + epb)

    [(read_ts, linktype, data)] = list(read_frames(path))
    assert linktype == 1 and data == frame and abs(read_ts - ts) < 1e-6


def test_vlan_tagged_frame():
    ts, frame = _frame()
    tagged = frame[:12] + b"\x81\x00\x00\x0a" + frame[12:]
    p = decode(ts, 1, tagged)
    assert p is not None and p.dport == 502


def test_non_ip_is_ignored():
    ts, frame = _frame()
    arp = frame[:12] + b"\x08\x06" + frame[14:]
    assert decode(ts, 1, arp) is None
