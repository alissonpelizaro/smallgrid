"""Hostile or broken traffic must never crash the engine."""

import random

from smallgrid import dnp3, modbus, netproto
from smallgrid.events import Decoder
from smallgrid.lab import dnp3_request, mb_devid_resp, mb_write_multi, tls_client_hello
from smallgrid.pcap import Packet, decode, read_frames

SEEDS = [
    mb_write_multi(1, 1, 0, [1, 2, 3]),
    mb_devid_resp(1, 1, {0: "Acme", 1: "X"}),
    dnp3_request(1, 5, b"\x0c\x01\x28\x01\x00\x00\x00" * 3),
    tls_client_hello("example.org", random.Random(0)),
]


def _mutations(rng: random.Random, n: int):
    for _ in range(n):
        data = bytearray(rng.choice(SEEDS))
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        if rng.random() < 0.3:
            data = data[: rng.randrange(len(data) + 1)]
        yield bytes(data)
    for _ in range(n):
        yield rng.randbytes(rng.randint(0, 80))


def test_payload_decoders_never_raise():
    rng = random.Random(42)
    for data in _mutations(rng, 3000):
        modbus.decode(data, request=True)
        modbus.decode(data, request=False)
        dnp3.decode(data)
        netproto.dns_query(data)
        netproto.tls_sni(data)


def test_frame_decoder_and_event_pipeline_never_raise():
    rng = random.Random(7)
    decoder = Decoder()
    for data in _mutations(rng, 2000):
        frame = bytes(12) + b"\x08\x00" + bytes([0x45, 0, 0, 0]) + rng.randbytes(16) + data
        for linktype in (1, 101, 113):
            decode(0.0, linktype, frame)
        decoder.events(Packet(0.0, "", "", "10.0.0.1", "10.0.0.2", "tcp", 1234, 502, 0x18, data))
        decoder.events(Packet(0.0, "", "", "10.0.0.1", "10.0.0.2", "udp", 1234, 20000, 0, data))


def test_truncated_capture_file(tmp_path):
    path = tmp_path / "cut.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + bytes(20) + bytes(16)[:10])
    assert list(read_frames(path)) == []
