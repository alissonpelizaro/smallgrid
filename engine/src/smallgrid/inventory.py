"""Passive asset inventory built from events."""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import Config
from .events import Event
from .netproto import remote_access_tool

# A few well-known OUIs of industrial and lab hardware. Extend freely; unknown vendors stay blank.
OUI_VENDORS = {
    "00:00:bc": "Rockwell Automation",
    "00:00:54": "Schneider Electric (Modicon)",
    "00:80:f4": "Schneider Electric (Telemecanique)",
    "00:0e:8c": "Siemens",
    "00:1b:1b": "Siemens",
    "00:90:e8": "Moxa",
    "00:a0:45": "Phoenix Contact",
    "00:30:de": "WAGO",
    "00:01:05": "Beckhoff",
    "00:80:63": "Hirschmann",
    "00:40:9d": "Digi International",
    "00:0d:b9": "PC Engines",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "00:50:56": "VMware (virtual machine)",
    "00:0c:29": "VMware (virtual machine)",
}

ROLE_LABELS = {
    "modbus-server": "PLC/RTU (Modbus server)",
    "modbus-client": "HMI/SCADA (Modbus client)",
    "dnp3-outstation": "RTU (DNP3 outstation)",
    "dnp3-master": "SCADA master (DNP3)",
    "programming": "Sends programming/restart commands",
    "identify": "Asks devices for make/model/firmware",
}
OT_ROLES = set(ROLE_LABELS)


def vendor_for(mac: str) -> str:
    if not mac:
        return ""
    if int(mac[:2], 16) & 0x02:
        return "(locally administered MAC)"
    return OUI_VENDORS.get(mac[:8].lower(), "")


@dataclass
class Asset:
    ip: str
    mac: str = ""
    vendor: str = ""
    first_seen: float = 0.0
    last_seen: float = 0.0
    active: bool = False  # has sent at least one packet
    roles: set[str] = field(default_factory=set)
    protocols: set[str] = field(default_factory=set)
    serves: set[str] = field(default_factory=set)  # "modbus/502/tcp"
    peers: set[str] = field(default_factory=set)
    external_peers: set[str] = field(default_factory=set)
    remote_access: set[str] = field(default_factory=set)
    device: dict[str, str] = field(default_factory=dict)

    @property
    def zone(self) -> str:
        return "OT" if self.roles & OT_ROLES or self.protocols else "IT"

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "vendor": self.vendor,
            "zone": self.zone,
            "roles": sorted(ROLE_LABELS.get(r, r) for r in self.roles),
            "protocols": sorted(self.protocols),
            "serves": sorted(self.serves),
            "peers": sorted(self.peers),
            "external_peers": sorted(self.external_peers),
            "remote_access": sorted(self.remote_access),
            "device": self.device,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


class Inventory:
    def __init__(self, config: Config):
        self.config = config
        self.assets: dict[str, Asset] = {}

    def get(self, ip: str) -> Asset | None:
        return self.assets.get(ip)

    def _asset(self, ip: str, ts: float) -> Asset | None:
        if not self.config.is_internal(ip):
            return None
        a = self.assets.get(ip)
        if a is None:
            a = self.assets[ip] = Asset(ip, first_seen=ts)
        a.last_seen = max(a.last_seen, ts)
        return a

    def is_ot(self, ip: str) -> bool:
        a = self.assets.get(ip)
        return a is not None and a.zone == "OT"

    def observe(self, ev: Event) -> None:
        src = self._asset(ev.src, ev.ts)
        if ev.kind == "host":
            if src:
                src.active = True
                src.mac = src.mac or ev.mac
                src.vendor = src.vendor or vendor_for(ev.mac)
            return
        if ev.kind == "listen":
            if src:
                src.serves.add(f"{ev.service or 'port'}/{ev.sport}/{ev.transport}")
            return
        dst = self._asset(ev.dst, ev.ts) if ev.dst else None
        if ev.kind == "conn":
            if src and dst:
                src.peers.add(ev.dst)
                dst.peers.add(ev.src)
            elif src and self.config.is_external(ev.dst):
                src.external_peers.add(ev.dst)
            elif dst and self.config.is_external(ev.src):
                dst.external_peers.add(ev.src)
        elif ev.kind == "ot":
            for a in (src, dst):
                if a:
                    a.protocols.add(ev.protocol)
            if ev.is_request:
                if src and ev.op in ("program", "restart", "stop"):
                    src.roles.add("programming")
                elif src and ev.op == "identify":
                    src.roles.add("identify")
                elif src:
                    src.roles.add("modbus-client" if ev.protocol == "modbus" else "dnp3-master")
                if dst:
                    dst.roles.add("modbus-server" if ev.protocol == "modbus" else "dnp3-outstation")
            elif src and "device" in ev.info:
                src.device.update(ev.info["device"])
        elif ev.kind in ("dns", "tls") and src:
            if tool := remote_access_tool(ev.name):
                src.remote_access.add(tool)

    def active_assets(self) -> list[Asset]:
        return sorted((a for a in self.assets.values() if a.active), key=lambda a: tuple(map(int, a.ip.split("."))))
