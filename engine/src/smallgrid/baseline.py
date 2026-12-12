"""Learn what normal looks like on a network, and save it as JSON.

OT networks are repetitive: the same HMI polls the same PLCs, writes the same registers, at similar
hours. The baseline records that, so the detector can flag what falls outside it.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from .config import Config
from .events import Event
from .inventory import Inventory
from .netproto import remote_access_tool

FORMAT_VERSION = 1


@dataclass
class Baseline:
    start: float = 0.0
    end: float = 0.0
    events: int = 0
    assets: dict[str, list[str]] = field(default_factory=dict)  # ip -> roles
    pairs: set[str] = field(default_factory=set)  # "client>server:port/transport"
    writers: set[str] = field(default_factory=set)  # "src>dst/protocol"
    write_ranges: dict[str, list[float]] = field(default_factory=dict)  # "dst|unit|address" -> [min, max, count]
    write_hours: dict[str, list[int]] = field(default_factory=dict)  # "src>dst" -> local hours with writes
    commands: set[str] = field(default_factory=set)  # "src>dst/protocol/function" for program/restart/stop
    identifiers: set[str] = field(default_factory=set)  # sources that asked devices to identify themselves
    external: set[str] = field(default_factory=set)  # "internal<>external"
    remote_access: set[str] = field(default_factory=set)  # "src|tool"

    @property
    def hours_learned(self) -> float:
        return (self.end - self.start) / 3600

    def is_ot(self, ip: str) -> bool:
        return bool(self.assets.get(ip))

    def save(self, path: str | Path) -> None:
        data = {"format": FORMAT_VERSION, **asdict(self)}
        for k, v in data.items():
            if isinstance(v, set):
                data[k] = sorted(v)
        Path(path).write_text(json.dumps(data, indent=1, sort_keys=True))

    @classmethod
    def load(cls, path: str | Path) -> Baseline:
        data = json.loads(Path(path).read_text())
        if data.pop("format", None) != FORMAT_VERSION:
            raise ValueError(f"{path}: unsupported baseline format")
        b = cls(**data)
        for name in ("pairs", "writers", "commands", "identifiers", "external", "remote_access"):
            setattr(b, name, set(getattr(b, name)))
        return b


def pair_key(ev: Event) -> str:
    return f"{ev.src}>{ev.dst}:{ev.dport}/{ev.transport}"


def external_key(internal: str, external: str) -> str:
    return f"{internal}<>{external}"


def range_key(ev: Event, address: int) -> str:
    return f"{ev.dst}|{ev.unit}|{address}"


class Learner:
    def __init__(self, config: Config, inventory: Inventory):
        self.config = config
        self.inventory = inventory
        self.b = Baseline()

    def observe(self, ev: Event) -> None:
        b, c = self.b, self.config
        b.start = b.start or ev.ts
        b.end = ev.ts
        b.events += 1
        if ev.kind == "conn":
            if c.is_internal(ev.src) and c.is_internal(ev.dst):
                b.pairs.add(pair_key(ev))
            elif c.is_internal(ev.src) and c.is_external(ev.dst):
                b.external.add(external_key(ev.src, ev.dst))
            elif c.is_internal(ev.dst) and c.is_external(ev.src):
                b.external.add(external_key(ev.dst, ev.src))
        elif ev.kind == "ot" and ev.is_request:
            if ev.op == "write":
                b.writers.add(f"{ev.src}>{ev.dst}/{ev.protocol}")
                hour = datetime.fromtimestamp(ev.ts, c.tz).hour
                hours = b.write_hours.setdefault(f"{ev.src}>{ev.dst}", [])
                if hour not in hours:
                    hours.append(hour)
                    hours.sort()
                for i, value in enumerate(ev.values):
                    r = b.write_ranges.setdefault(range_key(ev, ev.address + i), [value, value, 0])
                    r[0], r[1], r[2] = min(r[0], value), max(r[1], value), r[2] + 1
            elif ev.op in ("program", "restart", "stop"):
                b.commands.add(f"{ev.src}>{ev.dst}/{ev.protocol}/{ev.function}")
            elif ev.op == "identify":
                b.identifiers.add(ev.src)
        elif ev.kind in ("dns", "tls"):
            if tool := remote_access_tool(ev.name):
                b.remote_access.add(f"{ev.src}|{tool}")

    def finish(self) -> Baseline:
        # Non-empty roles mark an OT asset; "ot" covers OT traffic without a specific role.
        self.b.assets = {
            a.ip: (sorted(a.roles) or ["ot"]) if a.zone == "OT" else [] for a in self.inventory.active_assets()
        }
        return self.b
