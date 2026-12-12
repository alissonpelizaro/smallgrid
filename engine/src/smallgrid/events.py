"""Normalized events: what the rest of the engine sees, whatever the capture source."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Iterator

from . import dnp3, modbus, netproto
from .pcap import TCP_ACK, TCP_SYN, Packet, decode, read_frames

OT_PORTS = {
    102: "s7comm",
    502: "modbus",
    1911: "niagara-fox",
    2404: "iec-104",
    4840: "opc-ua",
    4911: "niagara-fox-tls",
    9600: "omron-fins",
    18245: "ge-srtp",
    20000: "dnp3",
    20256: "unitronics-pcom",
    44818: "ethernet-ip",
    47808: "bacnet",
}
REMOTE_ACCESS_PORTS = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
    5900: "VNC",
    5901: "VNC",
    5902: "VNC",
    5903: "VNC",
    5938: "TeamViewer",
    6568: "AnyDesk",
}
COMMON_PORTS = {
    25: "smtp",
    53: "dns",
    80: "http",
    123: "ntp",
    137: "netbios",
    139: "netbios",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    636: "ldaps",
    1433: "mssql",
    8080: "http-alt",
}


def service_name(port: int) -> str:
    return (
        OT_PORTS.get(port)
        or REMOTE_ACCESS_PORTS.get(port, "").lower()
        or COMMON_PORTS.get(port)
        or ""
    )


def _is_service_port(port: int) -> bool:
    return port < 1024 or port in OT_PORTS or port in REMOTE_ACCESS_PORTS or port in COMMON_PORTS


@dataclass(slots=True)
class Event:
    ts: float
    kind: str  # host | conn | listen | ot | dns | tls
    src: str
    dst: str = ""
    sport: int = 0
    dport: int = 0
    transport: str = ""
    mac: str = ""  # host: source MAC
    service: str = ""  # conn: service guessed from the server port
    protocol: str = ""  # ot: modbus | dnp3
    op: str = ""  # ot: read | write | program | restart | stop | identify | diagnostic | response | exception | other
    function: str = ""  # ot: protocol function name
    is_request: bool = True
    unit: int | None = None  # Modbus unit id, or DNP3 destination address
    address: int | None = None  # first register/coil touched (Modbus, 0-based protocol address)
    values: tuple[int, ...] = ()
    name: str = ""  # dns: query name, tls: SNI
    info: dict = field(default_factory=dict)


class Decoder:
    """Turn packets into events. Keeps the state needed to emit host/conn events once."""

    def __init__(self) -> None:
        self._hosts: set[str] = set()
        self._sessions: set[tuple] = set()
        self._listening: set[tuple] = set()

    def events(self, p: Packet) -> list[Event]:
        out: list[Event] = []
        if p.src not in self._hosts:
            self._hosts.add(p.src)
            out.append(Event(p.ts, "host", p.src, mac=p.src_mac))

        key = (p.transport, *sorted(((p.src, p.sport), (p.dst, p.dport))))
        if key not in self._sessions:
            self._sessions.add(key)
            client, cport, server, sport = _orient(p)
            out.append(
                Event(p.ts, "conn", client, server, cport, sport, p.transport, service=service_name(sport))
            )

        if _answers_as_server(p) and (p.src, p.sport, p.transport) not in self._listening:
            self._listening.add((p.src, p.sport, p.transport))
            out.append(Event(p.ts, "listen", p.src, sport=p.sport, transport=p.transport, service=service_name(p.sport)))

        if not p.payload:
            return out
        if p.transport == "tcp" and modbus.PORT in (p.sport, p.dport):
            out.extend(_ot(p, m) for m in modbus.decode(p.payload, request=p.dport == modbus.PORT))
        elif dnp3.PORT in (p.sport, p.dport):
            out.extend(_ot(p, m) for m in dnp3.decode(p.payload))
        elif p.transport == "udp" and p.dport == 53:
            if name := netproto.dns_query(p.payload):
                out.append(Event(p.ts, "dns", p.src, p.dst, p.sport, p.dport, "udp", name=name))
        elif p.transport == "tcp" and p.payload[0] == 0x16:
            if name := netproto.tls_sni(p.payload):
                out.append(Event(p.ts, "tls", p.src, p.dst, p.sport, p.dport, "tcp", name=name))
        return out


def _ot(p: Packet, m: dict) -> Event:
    return Event(p.ts, "ot", p.src, p.dst, p.sport, p.dport, p.transport, **m)


def _answers_as_server(p: Packet) -> bool:
    """True when the packet proves its source is serving on its source port."""
    if p.transport == "tcp":
        return p.flags & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK)
    return _is_service_port(p.sport) and not _is_service_port(p.dport) and bool(p.payload)


def _orient(p: Packet) -> tuple[str, int, str, int]:
    """Guess (client, client_port, server, server_port) from the first packet seen of a session."""
    forward = (p.src, p.sport, p.dst, p.dport)
    reverse = (p.dst, p.dport, p.src, p.sport)
    if p.transport == "tcp" and p.flags & TCP_SYN:
        return reverse if p.flags & TCP_ACK else forward
    if _is_service_port(p.dport) != _is_service_port(p.sport):
        return forward if _is_service_port(p.dport) else reverse
    return forward if p.dport <= p.sport else reverse


class Capture:
    """Iterate events from one or more capture files, in order, and keep simple counters."""

    def __init__(self, paths: Iterable[str]):
        self.paths = list(paths)
        self.frames = 0
        self.decoded = 0
        self.first_ts: float | None = None
        self.last_ts: float | None = None

    def __iter__(self) -> Iterator[Event]:
        decoder = Decoder()
        for path in self.paths:
            for ts, linktype, frame in read_frames(path):
                self.frames += 1
                p = decode(ts, linktype, frame)
                if p is None:
                    continue
                self.decoded += 1
                self.first_ts = ts if self.first_ts is None else self.first_ts
                self.last_ts = ts
                yield from decoder.events(p)
