"""Synthetic lab: a small water plant network, three days of normal traffic, and attack scenarios.

The traffic is generated, not captured from real equipment. It uses well-formed Modbus/TCP, DNP3
(with CRCs), DNS, NTP, TLS and VNC packets so every detection can be exercised and scored the same
way every time. Captures from a physical lab (OpenPLC, a real PLC, an HMI) should replace or join
these as they become available.

Network:
    OT 10.10.0.0/24   gateway .1, HMI .10, PLC .20 (Modbus), RTU .30 (DNP3)
    IT 10.10.1.0/24   gateway .1, office PC .50
"""

from __future__ import annotations

import itertools
import random
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable
from zoneinfo import ZoneInfo

from . import analysis, dnp3, report
from .baseline import Baseline
from .config import load
from .pcap import TCP_ACK, TCP_PSH, TCP_RST, TCP_SYN, PcapWriter

TIMEZONE = "America/Chicago"
START = datetime(2027, 1, 4)  # a Monday; the baseline covers days 0-2, scenarios run on day 3
BASELINE_DAYS = 3
SCENARIO_DAY = 3
WRITE_HOURS = (8, 10, 12, 14, 16)

GW, HMI, PLC, RTU = "10.10.0.1", "10.10.0.10", "10.10.0.20", "10.10.0.30"
IT_GW, OFFICE = "10.10.1.1", "10.10.1.50"
ROGUE_PI, LAPTOP = "10.10.0.99", "10.10.0.77"
MACS = {
    GW: "00:0d:b9:4a:10:01",
    HMI: "02:1a:2b:00:00:10",
    PLC: "00:80:f4:12:34:56",
    RTU: "00:90:e8:65:43:21",
    IT_GW: "00:0d:b9:4a:11:01",
    OFFICE: "02:1a:2b:00:01:50",
    ROGUE_PI: "b8:27:eb:5e:c0:99",
    LAPTOP: "02:1a:2b:00:00:77",
}
# Documentation ranges (RFC 5737) stand in for internet addresses.
MS_UPDATE, O365 = "198.51.100.10", "198.51.100.11"
TEAMVIEWER, ATTACKER_A, ATTACKER_B, C2 = "203.0.113.80", "203.0.113.66", "198.51.100.23", "203.0.113.200"

SITE_TOML = f"""# SmallGrid site configuration for the synthetic lab
timezone = "{TIMEZONE}"

[[tags]]
name = "Chlorine dosing setpoint (mg/L x100)"
host = "{PLC}"
unit = 1
address = 10
min = 100
max = 300

[[tags]]
name = "Clearwell high-level setpoint (inches)"
host = "{PLC}"
unit = 1
address = 12
min = 150
max = 220
"""


# --- packet building -----------------------------------------------------------------------------


def _addr(ip: str) -> bytes:
    return bytes(map(int, ip.split(".")))


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, _addr(src), _addr(dst)
    )
    return header[:10] + struct.pack("!H", _checksum(header)) + header[12:] + payload


def _tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = _addr(src) + _addr(dst) + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    return header[:16] + struct.pack("!H", _checksum(pseudo + header + payload)) + header[18:] + payload


def _udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    pseudo = _addr(src) + _addr(dst) + struct.pack("!BBH", 0, 17, length)
    return header[:6] + struct.pack("!H", _checksum(pseudo + header + payload) or 0xFFFF) + payload


def mb(tid: int, unit: int, pdu: bytes) -> bytes:
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def mb_read(tid: int, unit: int, address: int, qty: int) -> bytes:
    return mb(tid, unit, struct.pack("!BHH", 3, address, qty))


def mb_read_resp(tid: int, unit: int, values: list[int]) -> bytes:
    return mb(tid, unit, struct.pack(f"!BB{len(values)}H", 3, 2 * len(values), *values))


def mb_write(tid: int, unit: int, address: int, value: int) -> bytes:
    return mb(tid, unit, struct.pack("!BHH", 6, address, value))  # the response echoes the request


def mb_write_multi(tid: int, unit: int, address: int, values: list[int]) -> bytes:
    n = len(values)
    return mb(tid, unit, struct.pack(f"!BHHB{n}H", 16, address, n, 2 * n, *values))


def mb_write_multi_resp(tid: int, unit: int, address: int, qty: int) -> bytes:
    return mb(tid, unit, struct.pack("!BHH", 16, address, qty))


def mb_diag(tid: int, unit: int, sub: int) -> bytes:
    return mb(tid, unit, struct.pack("!BHH", 8, sub, 0))


def mb_devid(tid: int, unit: int) -> bytes:
    return mb(tid, unit, struct.pack("!BBBB", 43, 14, 1, 0))


def mb_devid_resp(tid: int, unit: int, objects: dict[int, str]) -> bytes:
    body = struct.pack("!BBBBBBB", 43, 14, 1, 0x01, 0, 0, len(objects))
    for oid, text in objects.items():
        body += struct.pack("!BB", oid, len(text)) + text.encode()
    return mb(tid, unit, body)


def dnp3_frame(ctrl: int, dst: int, src: int, user: bytes) -> bytes:
    header = struct.pack("<BBBBHH", 0x05, 0x64, 5 + len(user), ctrl, dst, src)
    out = header + struct.pack("<H", dnp3.crc(header))
    for i in range(0, len(user), 16):
        block = user[i : i + 16]
        out += block + struct.pack("<H", dnp3.crc(block))
    return out


def dnp3_request(seq: int, fc: int, objects: bytes = b"", dst: int = 10, src: int = 1) -> bytes:
    return dnp3_frame(0xC4, dst, src, bytes([0xC0 | seq & 0x3F, 0xC0 | seq & 0x0F, fc]) + objects)


def dnp3_response(seq: int, objects: bytes = b"", dst: int = 1, src: int = 10, iin: bytes = b"\x00\x00") -> bytes:
    return dnp3_frame(0x44, dst, src, bytes([0xC0 | seq & 0x3F, 0xC0 | seq & 0x0F, 129]) + iin + objects)


DNP3_CLASS0 = b"\x3c\x01\x06"  # group 60 var 1, all objects
DNP3_ANALOGS = b"\x1e\x01\x00\x00\x01" + struct.pack("<ii", 812, 799)  # group 30 var 1, points 0-1
DNP3_CROB = b"\x0c\x01\x28\x01\x00\x00\x00\x03\x01\xe8\x03\x00\x00\x00\x00\x00\x00\x00"  # group 12 var 1, latch on


def _qname(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def dns_query(qid: int, name: str) -> bytes:
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _qname(name) + struct.pack("!HH", 1, 1)


def dns_answer(qid: int, name: str, ip: str) -> bytes:
    question = _qname(name) + struct.pack("!HH", 1, 1)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + _addr(ip)
    return struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + question + answer


def tls_client_hello(name: str, rng: random.Random) -> bytes:
    sni = name.encode()
    server_name = struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni
    extensions = struct.pack("!HH", 0, len(server_name)) + server_name
    body = (
        b"\x03\x03" + rng.randbytes(32) + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )  # fmt: skip
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


TLS_SERVER_HELLO = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00"
NTP_REQUEST = b"\x23" + bytes(47)
NTP_REPLY = b"\x24" + bytes(47)


# --- traffic ------------------------------------------------------------------------------------


class Lab:
    def __init__(self, seed: int = 7):
        self.rng = random.Random(seed)
        self.tz = ZoneInfo(TIMEZONE)
        self.frames: list[tuple[float, bytes]] = []
        self._ident = itertools.count(1)
        self._ports = itertools.count(49200)

    def at(self, day: int, hour: int, minute: int = 0, second: float = 0.0) -> float:
        local = START + timedelta(days=day, hours=hour, minutes=minute, seconds=second)
        return local.replace(tzinfo=self.tz).timestamp()

    def port(self) -> int:
        return next(self._ports)

    def _mac(self, ip: str, peer: str) -> str:
        if ip in MACS:
            return MACS[ip]
        return MACS[GW] if peer.startswith("10.10.0.") else MACS[IT_GW]  # internet traffic crosses a gateway

    def send(self, ts: float, src: str, dst: str, proto: int, segment: bytes) -> None:
        eth = bytes.fromhex(self._mac(dst, src).replace(":", "")) + bytes.fromhex(self._mac(src, dst).replace(":", ""))
        self.frames.append((ts, eth + b"\x08\x00" + _ipv4(src, dst, proto, segment, next(self._ident) & 0xFFFF)))

    def udp(self, ts: float, src: str, sport: int, dst: str, dport: int, payload: bytes) -> None:
        self.send(ts, src, dst, 17, _udp(src, dst, sport, dport, payload))

    def tcp(self, client: str, server: str, dport: int) -> TcpSession:
        return TcpSession(self, client, server, self.port(), dport)

    def save(self, path: Path) -> None:
        with PcapWriter(path) as w:
            for ts, frame in sorted(self.frames, key=lambda f: f[0]):
                w.write(ts, frame)
        self.frames = []


class TcpSession:
    def __init__(self, lab: Lab, client: str, server: str, cport: int, sport: int):
        self.lab, self.client, self.server, self.cport, self.sport = lab, client, server, cport, sport
        self.cseq, self.sseq = lab.rng.getrandbits(32), lab.rng.getrandbits(32)

    def _segment(self, ts: float, from_client: bool, flags: int, payload: bytes = b"") -> None:
        if from_client:
            src, dst, sp, dp, seq, ack = self.client, self.server, self.cport, self.sport, self.cseq, self.sseq
        else:
            src, dst, sp, dp, seq, ack = self.server, self.client, self.sport, self.cport, self.sseq, self.cseq
        self.lab.send(ts, src, dst, 6, _tcp(src, dst, sp, dp, seq, ack, flags, payload))
        advance = len(payload) + (1 if flags & TCP_SYN else 0)
        if from_client:
            self.cseq = (self.cseq + advance) & 0xFFFFFFFF
        else:
            self.sseq = (self.sseq + advance) & 0xFFFFFFFF

    def open(self, ts: float, accept: bool | None = True) -> TcpSession:
        """accept=True: handshake; False: the host answers with RST; None: no answer at all."""
        self._segment(ts, True, TCP_SYN)
        if accept:
            self._segment(ts + 0.0005, False, TCP_SYN | TCP_ACK)
            self._segment(ts + 0.001, True, TCP_ACK)
        elif accept is False:
            self._segment(ts + 0.0005, False, TCP_RST | TCP_ACK)
        return self

    def exchange(self, ts: float, request: bytes, response: bytes | None = None) -> None:
        self._segment(ts, True, TCP_PSH | TCP_ACK, request)
        if response is not None:
            self._segment(ts + 0.004, False, TCP_PSH | TCP_ACK, response)

    def reply(self, ts: float, payload: bytes) -> None:
        self._segment(ts, False, TCP_PSH | TCP_ACK, payload)


def normal(lab: Lab, t0: float, t1: float) -> None:
    """Normal plant and office traffic between t0 and t1."""
    rng = lab.rng
    modbus_ops: list[tuple[float, Callable[[int], tuple[bytes, bytes]]]] = []
    dnp3_ops: list[tuple[float, Callable[[int], tuple[bytes, bytes]]]] = []

    t, level = t0 + 1, 120
    while t < t1:  # the HMI polls the PLC and the RTU every minute
        level = max(90, min(170, level + rng.randint(-2, 2)))
        values = [150, level, 190, 1, 0, 7, 0, 0, 0, 0]
        modbus_ops.append((t, lambda tid, v=values: (mb_read(tid, 1, 0, 10), mb_read_resp(tid, 1, v))))
        dnp3_ops.append((t + 0.5, lambda seq: (dnp3_request(seq, 1, DNP3_CLASS0), dnp3_response(seq, DNP3_ANALOGS))))
        t += 60

    first_day = int((t0 - lab.at(0, 0)) // 86400)
    last_day = int((t1 - lab.at(0, 0)) // 86400)
    for day in range(first_day, last_day + 1):
        for hour in WRITE_HOURS:  # operators adjust setpoints and run pumps during the day shift
            ts = lab.at(day, hour, rng.randint(1, 25))
            chlorine, level_sp = rng.randint(140, 160), rng.randint(180, 200)
            modbus_ops.append((ts, lambda tid, v=chlorine: (mb_write(tid, 1, 10, v), mb_write(tid, 1, 10, v))))
            modbus_ops.append((ts + 120, lambda tid, v=level_sp: (mb_write(tid, 1, 12, v), mb_write(tid, 1, 12, v))))
            dnp3_ops.append((ts + 300, lambda seq: (dnp3_request(seq, 5, DNP3_CROB), dnp3_response(seq, DNP3_CROB))))
        for hour in range(24):  # the HMI syncs its clock from the gateway every hour
            ts = lab.at(day, hour, 5)
            if t0 <= ts < t1:
                lab.udp(ts, HMI, 50123, GW, 123, NTP_REQUEST)
                lab.udp(ts + 0.01, GW, 123, HMI, 50123, NTP_REPLY)
        ts = lab.at(day, 6)
        if t0 <= ts < t1:
            qid = rng.getrandbits(16)
            lab.udp(ts, HMI, 50124, GW, 53, dns_query(qid, "time.windows.com"))
            lab.udp(ts + 0.01, GW, 53, HMI, 50124, dns_answer(qid, "time.windows.com", "198.51.100.30"))
        for hour in range(8, 17, 2):  # the office PC checks mail and updates
            ts = lab.at(day, hour, rng.randint(0, 50))
            name, ip = rng.choice((("www.microsoft.com", MS_UPDATE), ("outlook.office365.com", O365)))
            if t0 <= ts < t1:
                qid, sport = rng.getrandbits(16), lab.port()
                lab.udp(ts, OFFICE, sport, IT_GW, 53, dns_query(qid, name))
                lab.udp(ts + 0.01, IT_GW, 53, OFFICE, sport, dns_answer(qid, name, ip))
                s = lab.tcp(OFFICE, ip, 443).open(ts + 0.05)
                s.exchange(ts + 0.06, tls_client_hello(name, rng), TLS_SERVER_HELLO)

    for client_server, ops in (((HMI, PLC, 502), modbus_ops), ((HMI, RTU, 20000), dnp3_ops)):
        ops = sorted((op for op in ops if t0 <= op[0] < t1), key=lambda op: op[0])
        session = lab.tcp(*client_server).open(t0)
        for n, (ts, build) in enumerate(ops, start=1):
            session.exchange(ts, *build(n & 0xFFFF if client_server[2] == 502 else n & 0x0F))


# --- scenarios ----------------------------------------------------------------------------------


def _s1(lab: Lab, day: int) -> None:
    ts = lab.at(day, 13, 20)
    qid = lab.rng.getrandbits(16)
    lab.udp(ts, HMI, 50125, GW, 53, dns_query(qid, "router15.teamviewer.com"))
    lab.udp(ts + 0.01, GW, 53, HMI, 50125, dns_answer(qid, "router15.teamviewer.com", TEAMVIEWER))
    tv = lab.tcp(HMI, TEAMVIEWER, 443).open(ts + 1)
    tv.exchange(ts + 1.1, tls_client_hello("router15.teamviewer.com", lab.rng), TLS_SERVER_HELLO)
    lab.tcp(HMI, PLC, 502).open(lab.at(day, 13, 30)).exchange(
        lab.at(day, 13, 30, 1), mb_write(1, 1, 10, 11100), mb_write(1, 1, 10, 11100)
    )


def _s2(lab: Lab, day: int) -> None:
    s = lab.tcp(ATTACKER_A, PLC, 502).open(lab.at(day, 10, 15))
    s.exchange(lab.at(day, 10, 15, 1), mb_read(1, 1, 0, 10), mb_read_resp(1, 1, [150, 120, 190, 1, 0, 7, 0, 0, 0, 0]))
    text = [0x4841, 0x434B, 0x4544, 0x2121, 0x0000]  # "HACKED!!" on the HMI screen
    s.exchange(lab.at(day, 10, 15, 3), mb_write_multi(2, 1, 100, text), mb_write_multi_resp(2, 1, 100, len(text)))


def _s3(lab: Lab, day: int) -> None:
    vnc = lab.tcp(ATTACKER_B, HMI, 5900).open(lab.at(day, 1, 50))
    vnc.reply(lab.at(day, 1, 50, 1), b"RFB 003.008\n")
    vnc.exchange(lab.at(day, 1, 50, 2), b"RFB 003.008\n", b"\x01\x02")
    lab.tcp(HMI, PLC, 502).open(lab.at(day, 2, 10)).exchange(
        lab.at(day, 2, 10, 1), mb_write(1, 1, 12, 400), mb_write(1, 1, 12, 400)
    )


def _s4(lab: Lab, day: int) -> None:
    ts = lab.at(day, 10, 30)
    for i, last in enumerate(range(2, 41)):
        ip = f"10.10.0.{last}"
        accept = True if ip == HMI else (False if ip in (PLC, RTU) else None)
        lab.tcp(OFFICE, ip, 445).open(ts + i * 0.3, accept)
    smb = lab.tcp(OFFICE, HMI, 445).open(lab.at(day, 10, 31))
    smb.exchange(lab.at(day, 10, 31, 1), b"\x00\x00\x00\x2f\xfeSMB" + bytes(40), b"\x00\x00\x00\x2f\xfeSMB" + bytes(40))


def _s5(lab: Lab, day: int) -> None:
    s = lab.tcp(GW, PLC, 502).open(lab.at(day, 10, 20))
    identity = {0: "Schneider Electric", 1: "BMX P34 2020", 2: "v3.10"}
    s.exchange(lab.at(day, 10, 20, 1), mb_devid(1, 1), mb_devid_resp(1, 1, identity))
    out = lab.tcp(PLC, C2, 443).open(lab.at(day, 10, 40))
    out.exchange(lab.at(day, 10, 40, 1), tls_client_hello("updates.example-cdn.net", lab.rng), TLS_SERVER_HELLO)


def _s6(lab: Lab, day: int) -> None:
    ts = lab.at(day, 10, 10)
    for i, last in enumerate(range(2, 61)):
        ip = f"10.10.0.{last}"
        accept = True if ip == PLC else (False if ip in (HMI, RTU, GW) else None)
        lab.tcp(ROGUE_PI, ip, 502).open(ts + i * 0.05, accept)
    s = lab.tcp(ROGUE_PI, PLC, 502).open(ts + 10)
    identity = {0: "Schneider Electric", 1: "BMX P34 2020", 2: "v3.10"}
    s.exchange(ts + 11, mb_devid(1, 1), mb_devid_resp(1, 1, identity))


def _s7(lab: Lab, day: int) -> None:
    rtu = lab.tcp(LAPTOP, RTU, 20000).open(lab.at(day, 10, 5))
    rtu.exchange(lab.at(day, 10, 5, 1), dnp3_request(0, 13, src=3), dnp3_response(0, b"\x34\x02\x07\x01\x10\x27", dst=3))
    plc = lab.tcp(LAPTOP, PLC, 502).open(lab.at(day, 10, 7))
    plc.exchange(lab.at(day, 10, 7, 1), mb_diag(1, 1, 1), mb_diag(1, 1, 1))


def _s8(lab: Lab, day: int) -> None:
    lab.tcp(HMI, PLC, 502).open(lab.at(day, 3, 0)).exchange(
        lab.at(day, 3, 0, 1), mb_write(1, 1, 10, 150), mb_write(1, 1, 10, 150)
    )


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    inspired_by: str
    expected: frozenset[str]
    window: tuple[int, int]  # local start hour, end hour on the scenario day
    attack: Callable[[Lab, int], None] | None


SCENARIOS = [
    Scenario("normal", "Normal operations, no attack", "-", frozenset(), (9, 12), None),
    Scenario(
        "s1_remote_setpoint",
        "Remote access software on the HMI; chemical dosing setpoint pushed far out of range",
        "Oldsmar, FL (2021)", frozenset({"D3", "D6", "D8"}), (13, 14), _s1,
    ),
    Scenario(
        "s2_internet_plc_write",
        "A PLC reachable from the internet receives writes from an outside address",
        "Unitronics PLCs at US water utilities (2023)", frozenset({"D2", "D3", "D8"}), (10, 11), _s2,
    ),
    Scenario(
        "s3_remote_hmi_overflow",
        "VNC from the internet into the HMI at night; tank high-level setpoint raised",
        "Muleshoe, TX (2024)", frozenset({"D3", "D4", "D6", "D8"}), (1, 3), _s3,
    ),
    Scenario(
        "s4_it_lateral",
        "Office computer sweeps the network over SMB and reaches the HMI",
        "Arkansas City, KS (2024)", frozenset({"D1", "D7"}), (10, 11), _s4,
    ),
    Scenario(
        "s5_edge_discovery",
        "The network gateway queries PLC identity; the PLC calls out to the internet",
        "Volt Typhoon advisories (2024)", frozenset({"D1", "D7", "D8"}), (10, 11), _s5,
    ),
    Scenario(
        "s6_rogue_device_scan",
        "A new Raspberry Pi scans for Modbus devices and reads the PLC identity",
        "Generic reconnaissance", frozenset({"D1", "D7"}), (10, 11), _s6,
    ),
    Scenario(
        "s7_program_restart",
        "An unknown laptop cold-restarts the RTU and restarts PLC communications",
        "Generic maintenance abuse", frozenset({"D1", "D5"}), (10, 11), _s7,
    ),
    Scenario(
        "s8_offhours_write",
        "The HMI writes a normal value at 3 a.m.",
        "Stolen credentials or insider", frozenset({"D4"}), (2, 4), _s8,
    ),
]  # fmt: skip


@dataclass
class Score:
    scenario: Scenario
    fired: frozenset[str]

    @property
    def passed(self) -> bool:
        return self.fired == self.scenario.expected


def generate(outdir: str | Path, seed: int = 7) -> Path:
    """Write site.toml, baseline.pcap and one pcap per scenario."""
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "site.toml").write_text(SITE_TOML)
    lab = Lab(seed)
    normal(lab, lab.at(0, 0), lab.at(BASELINE_DAYS, 0))
    lab.save(out / "baseline.pcap")
    for sc in SCENARIOS:
        start, end = sc.window
        normal(lab, lab.at(SCENARIO_DAY, start), lab.at(SCENARIO_DAY, end))
        if sc.attack:
            sc.attack(lab, SCENARIO_DAY)
        lab.save(out / f"{sc.name}.pcap")
    return out


def run(outdir: str | Path, seed: int = 7, reports: bool = True) -> list[Score]:
    """Generate the lab, learn the baseline, analyze every scenario and score it."""
    out = generate(outdir, seed)
    config = load(out / "site.toml")
    learned = analysis.learn([str(out / "baseline.pcap")], config)
    learned.baseline.save(out / "baseline.json")
    baseline = Baseline.load(out / "baseline.json")
    scores = []
    for sc in SCENARIOS:
        result = analysis.analyze([str(out / f"{sc.name}.pcap")], config, baseline=baseline)
        if reports:
            report.write_html(result, out / f"{sc.name}.html")
        scores.append(Score(sc, frozenset(a.detection for a in result.alerts)))
    return scores
