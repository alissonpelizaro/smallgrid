"""Detections D1-D8: compare live events against the baseline.

Every alert keeps structured facts; explain.py turns them into plain language.
Nothing here ever sends traffic: detection is read-only by design.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime

from .baseline import Baseline, external_key, pair_key, range_key
from .config import Config
from .events import OT_PORTS, REMOTE_ACCESS_PORTS, Event
from .inventory import Inventory
from .netproto import remote_access_tool

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# (title, MITRE ATT&CK for ICS technique id, technique name) per detection variant.
VARIANTS = {
    ("D1", "device"): ("New device on the network", None, None),
    ("D1", "pair"): ("New connection to control equipment", None, None),
    ("D2", "writer"): ("Control command from an unexpected device", "T0855", "Unauthorized Command Message"),
    ("D3", "limit"): ("Process value set outside its safe limits", "T0836", "Modify Parameter"),
    ("D3", "range"): ("Process value set outside its normal range", "T0836", "Modify Parameter"),
    ("D3", "new"): ("Value changed in a register that never changes", "T0836", "Modify Parameter"),
    ("D4", "hour"): ("Control command at an unusual hour", "T0855", "Unauthorized Command Message"),
    ("D5", "program"): ("Device program changed or loaded", "T0843", "Program Download"),
    ("D5", "restart"): ("Control device restarted", "T0816", "Device Restart/Shutdown"),
    ("D5", "stop"): ("Control device stopped", "T0816", "Device Restart/Shutdown"),
    ("D6", "tool"): ("Remote access software in use", "T0822", "External Remote Services"),
    ("D6", "inbound"): ("Remote access from the internet", "T0822", "External Remote Services"),
    ("D6", "internal"): ("New remote access session", "T0886", "Remote Services"),
    ("D7", "scan"): ("Network scan", "T0846", "Remote System Discovery"),
    ("D7", "identify"): ("Device asked for make, model and firmware", "T0888", "Remote System Information Discovery"),
    ("D8", "inbound"): ("Control device reached from the internet", "T0883", "Internet Accessible Device"),
    ("D8", "outbound"): ("Control device talking to the internet", None, None),
}


@dataclass
class Alert:
    detection: str
    variant: str
    severity: str
    ts: float
    src: str
    dst: str
    facts: dict = field(default_factory=dict)
    count: int = 1
    last_ts: float = 0.0

    @property
    def title(self) -> str:
        return VARIANTS[(self.detection, self.variant)][0]

    @property
    def technique(self) -> tuple[str, str] | None:
        _, tid, name = VARIANTS[(self.detection, self.variant)]
        return (tid, name) if tid else None


class Detector:
    def __init__(self, baseline: Baseline, config: Config, inventory: Inventory):
        self.b = baseline
        self.c = config
        self.inv = inventory
        self._alerts: dict[str, Alert] = {}
        self._recent: dict[str, deque] = defaultdict(deque)
        self.notes: list[str] = []
        self.check_hours = baseline.hours_learned >= 24
        if not self.check_hours:
            self.notes.append(
                f"D4 (unusual hours) is off: the baseline covers {baseline.hours_learned:.1f} h; it needs at least 24 h."
            )

    @property
    def alerts(self) -> list[Alert]:
        return sorted(self._alerts.values(), key=lambda a: (SEVERITY_ORDER[a.severity], a.ts))

    def is_ot(self, ip: str) -> bool:
        return self.b.is_ot(ip) or self.inv.is_ot(ip)

    def _known(self, ip: str) -> bool:
        a = self.inv.get(ip)
        return ip in self.b.assets or (a is not None and a.active)

    def _raise(
        self, detection: str, variant: str, severity: str, ev: Event, key: str, dst: str | None = None, **facts
    ) -> Alert:
        k = f"{detection}|{variant}|{key}"
        if a := self._alerts.get(k):
            a.count += 1
            a.last_ts = ev.ts
            return a
        a = self._alerts[k] = Alert(
            detection, variant, severity, ev.ts, ev.src, ev.dst if dst is None else dst, facts, last_ts=ev.ts
        )
        return a

    def process(self, ev: Event) -> None:
        handler = getattr(self, f"_on_{ev.kind}", None)
        if handler:
            handler(ev)

    # --- handlers -------------------------------------------------------------------------------

    def _on_host(self, ev: Event) -> None:
        if self.c.is_internal(ev.src) and ev.src not in self.b.assets:
            a = self.inv.get(ev.src)
            self._raise("D1", "device", "medium", ev, ev.src, mac=ev.mac, vendor=a.vendor if a else "")

    def _on_conn(self, ev: Event) -> None:
        c = self.c
        src_int, dst_int = c.is_internal(ev.src), c.is_internal(ev.dst)
        tool = REMOTE_ACCESS_PORTS.get(ev.dport)

        if src_int and dst_int:
            self._track_scan(ev)
            if pair_key(ev) in self.b.pairs or not self._known(ev.dst):
                return
            if tool:
                self._raise("D6", "internal", "medium", ev, pair_key(ev), tool=tool, port=ev.dport)
            elif self.is_ot(ev.src) or self.is_ot(ev.dst) or ev.dport in OT_PORTS:
                self._raise("D1", "pair", "medium", ev, pair_key(ev), port=ev.dport, service=ev.service)
        elif dst_int and c.is_external(ev.src):
            if tool:
                self._raise("D6", "inbound", "high", ev, f"{ev.dst}:{ev.dport}", tool=tool, port=ev.dport)
            known = external_key(ev.dst, ev.src) in self.b.external
            if not known and (self.is_ot(ev.dst) or ev.dport in OT_PORTS):
                self._raise("D8", "inbound", "critical", ev, f"{ev.dst}<{ev.src}", port=ev.dport, service=ev.service)
        elif src_int and c.is_external(ev.dst):
            if self.is_ot(ev.src) and external_key(ev.src, ev.dst) not in self.b.external:
                self._raise("D8", "outbound", "high", ev, f"{ev.src}>{ev.dst}", port=ev.dport, service=ev.service)

    def _track_scan(self, ev: Event) -> None:
        recent = self._recent[ev.src]
        recent.append((ev.ts, ev.dst, ev.dport))
        while recent and ev.ts - recent[0][0] > self.c.scan_window:
            recent.popleft()
        targets = {dst for _, dst, _ in recent}
        if len(targets) >= self.c.scan_threshold:
            ot_ports = sorted({p for _, _, p in recent if p in OT_PORTS})
            severity = "high" if ot_ports else "medium"
            a = self._raise(
                "D7", "scan", severity, ev, ev.src, dst="",
                targets=len(targets), window=int(self.c.scan_window), ot_ports=ot_ports,
            )  # fmt: skip
            a.facts["targets"] = max(a.facts["targets"], len(targets))
            a.facts["ot_ports"] = sorted(set(a.facts["ot_ports"]) | set(ot_ports))

    def _on_ot(self, ev: Event) -> None:
        if not ev.is_request:
            return
        proto = ev.protocol
        if ev.op == "write":
            if f"{ev.src}>{ev.dst}/{proto}" not in self.b.writers:
                self._raise("D2", "writer", "high", ev, f"{ev.src}>{ev.dst}/{proto}", function=ev.function)
            if ev.address is not None:
                self._check_values(ev)
            self._check_hour(ev)
        elif ev.op in ("program", "restart", "stop"):
            key = f"{ev.src}>{ev.dst}/{proto}/{ev.function}"
            if key in self.b.commands:
                severity = "medium"
            else:
                severity = "high" if ev.op == "program" else "critical"
            self._raise("D5", ev.op, severity, ev, key, function=ev.function, protocol=proto)
        elif ev.op == "identify" and ev.src not in self.b.identifiers:
            self._raise("D7", "identify", "medium", ev, ev.src, function=ev.function, protocol=proto)

    def _check_values(self, ev: Event) -> None:
        for i, value in enumerate(ev.values):
            address = ev.address + i
            rk = range_key(ev, address)
            tag = self.c.tag_for(ev.dst, ev.unit, address)
            facts = {"value": value, "address": address, "unit": ev.unit, "function": ev.function}
            if tag and ((tag.min is not None and value < tag.min) or (tag.max is not None and value > tag.max)):
                self._raise("D3", "limit", "critical", ev, rk, tag=tag.name, min=tag.min, max=tag.max, **facts)
            elif rk in self.b.write_ranges:
                lo, hi, _ = self.b.write_ranges[rk]
                tolerance = max((hi - lo) * 0.25, 1.0)
                if not lo - tolerance <= value <= hi + tolerance:
                    self._raise("D3", "range", "high", ev, rk, low=lo, high=hi, tag=tag.name if tag else "", **facts)
            elif not tag:
                self._raise("D3", "new", "medium", ev, f"{ev.dst}|{ev.unit}", **facts)

    def _check_hour(self, ev: Event) -> None:
        hours = self.b.write_hours.get(f"{ev.src}>{ev.dst}")
        if not self.check_hours or not hours:
            return
        local = datetime.fromtimestamp(ev.ts, self.c.tz)
        if not {local.hour, (local.hour - 1) % 24, (local.hour + 1) % 24} & set(hours):
            self._raise(
                "D4", "hour", "medium", ev, f"{ev.src}>{ev.dst}|{local.hour}",
                local_time=local.strftime("%Y-%m-%d %H:%M %Z"), usual_hours=hours, function=ev.function,
            )  # fmt: skip

    def _on_dns(self, ev: Event) -> None:
        tool = remote_access_tool(ev.name)
        if tool and f"{ev.src}|{tool}" not in self.b.remote_access:
            severity = "high" if self.is_ot(ev.src) else "medium"
            self._raise(
                "D6", "tool", severity, ev, f"{ev.src}|{tool}", dst="", tool=tool, name=ev.name, ot=self.is_ot(ev.src)
            )

    _on_tls = _on_dns
