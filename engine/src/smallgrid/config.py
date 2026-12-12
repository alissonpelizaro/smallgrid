"""Site configuration (TOML). Every field is optional."""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo

DEFAULT_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8"]


@dataclass
class Tag:
    """A process value with safe limits set by the operator, e.g. a chemical dosing setpoint."""

    host: str
    address: int
    unit: int | None = None
    name: str = ""
    min: float | None = None
    max: float | None = None


@dataclass
class Config:
    timezone: str = "UTC"
    internal_networks: list[str] = field(default_factory=lambda: list(DEFAULT_INTERNAL))
    tags: list[Tag] = field(default_factory=list)
    scan_threshold: int = 10  # distinct internal hosts contacted ...
    scan_window: float = 60.0  # ... within this many seconds

    def __post_init__(self) -> None:
        self.tz = ZoneInfo(self.timezone)
        self._nets = [ipaddress.ip_network(n) for n in self.internal_networks]
        self._internal: dict[str, bool] = {}

    def is_internal(self, ip: str) -> bool:
        if ip not in self._internal:
            addr = ipaddress.ip_address(ip)
            self._internal[ip] = any(addr in n for n in self._nets)
        return self._internal[ip]

    def is_external(self, ip: str) -> bool:
        if self.is_internal(ip):
            return False
        addr = ipaddress.ip_address(ip)
        return not (addr.is_multicast or addr.is_unspecified or ip == "255.255.255.255")

    def tag_for(self, host: str, unit: int | None, address: int) -> Tag | None:
        for tag in self.tags:
            if tag.host == host and tag.address == address and tag.unit in (None, unit):
                return tag
        return None


def load(path: str | Path | None) -> Config:
    if path is None:
        return Config()
    with open(path, "rb") as f:
        data = tomllib.load(f)
    tags = [Tag(**t) for t in data.pop("tags", [])]
    return Config(**data, tags=tags)
