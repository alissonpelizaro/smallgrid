"""Internet exposure check: what the internet can see at a utility's public address.

Passive only: results come from data that internet search engines already collected (Shodan). We never
scan the address ourselves, and we only check addresses the utility proved it controls by visiting from
them.
"""

from __future__ import annotations

import ipaddress
import json
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

from smallgrid.events import OT_PORTS

USER_AGENT = "SmallGrid-Community/0.1"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "info": 3}


@dataclass
class HostData:
    ports: list[int] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)


@dataclass
class Finding:
    key: str  # stable id, used to tell new findings from known ones
    severity: str  # critical | high | medium | info
    title: str
    what: str
    fix: str
    port: int | None = None
    cves: list[str] = field(default_factory=list)


class ProviderError(Exception):
    pass


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _get_json(url: str, timeout: float = 10.0) -> dict | None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as e:
        if e.code == 404:  # nothing known about this address
            return None
        raise ProviderError(f"lookup failed: HTTP {e.code}") from e
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise ProviderError(f"lookup failed: {e}") from e


class InternetDB:
    """Shodan InternetDB: free, no API key, refreshed weekly. Check its terms before commercial use."""

    name = "Shodan InternetDB"

    def lookup(self, ip: str) -> HostData:
        data = _get_json(f"https://internetdb.shodan.io/{ip}") or {}
        return HostData(
            sorted(data.get("ports", [])), sorted(data.get("vulns", [])), data.get("tags", []), data.get("cpes", [])
        )


class ShodanHost:
    """Shodan host API: needs a paid API key, richer and fresher data."""

    name = "Shodan"

    def __init__(self, api_key: str):
        self.api_key = api_key

    def lookup(self, ip: str) -> HostData:
        data = _get_json(f"https://api.shodan.io/shodan/host/{ip}?key={self.api_key}&minify=true") or {}
        return HostData(sorted(data.get("ports", [])), sorted(data.get("vulns", [])), data.get("tags", []))


class StaticProvider:
    """Fixed answers, for tests and demos."""

    name = "Demo data"

    def __init__(self, hosts: dict[str, HostData], default: HostData | None = None):
        self.hosts = hosts
        self.default = default

    def lookup(self, ip: str) -> HostData:
        return self.hosts.get(ip) or self.default or HostData()


DEMO_HOST = HostData(ports=[80, 5900, 20256], cves=["CVE-2023-6448"], tags=["ics"])
DEMO_KEV = {
    "CVE-2023-6448": {
        "vendorProject": "Unitronics",
        "product": "Vision PLC and HMI",
        "vulnerabilityName": "Unitronics Vision PLC and HMI Insecure Default Password",
    }
}


class Kev:
    """CISA Known Exploited Vulnerabilities catalog, cached on disk and refreshed daily."""

    URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    MAX_AGE = 86400

    def __init__(self, data_dir: Path, entries: dict[str, dict] | None = None):
        self.path = Path(data_dir) / "kev.json"
        self._entries = entries

    @property
    def entries(self) -> dict[str, dict]:
        if self._entries is None:
            fresh = self.path.exists() and time.time() - self.path.stat().st_mtime < self.MAX_AGE
            if not fresh:
                try:
                    self.refresh()
                except ProviderError:
                    pass  # keep using a stale copy, or none
            self._entries = self._load()
        return self._entries

    def _load(self) -> dict[str, dict]:
        if not self.path.exists():
            return {}
        data = json.loads(self.path.read_text())
        return {v["cveID"]: v for v in data.get("vulnerabilities", [])}

    def refresh(self) -> int:
        data = _get_json(self.URL, timeout=30)
        if not data or "vulnerabilities" not in data:
            raise ProviderError("unexpected KEV feed format")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data))
        self._entries = None
        return len(data["vulnerabilities"])


REMOTE_ACCESS = {
    23: ("high", "Telnet", "Telnet sends passwords without encryption and is a favorite target of attackers."),
    3389: ("high", "Remote Desktop (RDP)", "Remote Desktop open to the internet is one of the main ways ransomware gets in."),
    5900: ("high", "VNC remote control", "VNC lets someone see and control a screen. Some VNC setups have no password at all."),
    5901: ("high", "VNC remote control", "VNC lets someone see and control a screen. Some VNC setups have no password at all."),
    5902: ("high", "VNC remote control", "VNC lets someone see and control a screen. Some VNC setups have no password at all."),
    5903: ("high", "VNC remote control", "VNC lets someone see and control a screen. Some VNC setups have no password at all."),
    5938: ("high", "TeamViewer", "Remote control software reachable from the internet."),
    22: ("medium", "SSH remote login", "SSH is encrypted, but it is still a login that anyone on the internet can try."),
}  # fmt: skip
OTHER_SERVICES = {
    21: ("high", "File transfer (FTP)", "FTP sends files and passwords without encryption."),
    139: ("high", "Windows file sharing (NetBIOS)", "Windows file sharing should never be open to the internet."),
    445: ("high", "Windows file sharing (SMB)", "Windows file sharing should never be open to the internet; worms and ransomware spread through it."),
    1433: ("high", "Database (SQL Server)", "A database open to the internet can leak or lose data."),
    3306: ("high", "Database (MySQL)", "A database open to the internet can leak or lose data."),
    5432: ("high", "Database (PostgreSQL)", "A database open to the internet can leak or lose data."),
    161: ("medium", "SNMP device management", "SNMP can reveal device details and sometimes allows changes."),
    1900: ("medium", "UPnP", "UPnP can let devices open holes in your firewall by themselves."),
    80: ("medium", "Web page (HTTP)", "An unencrypted web page. It may be an HMI, a camera or a router admin page."),
    8080: ("medium", "Web page (HTTP)", "An unencrypted web page. It may be an HMI, a camera or a router admin page."),
    443: ("info", "Secure web page or VPN (HTTPS)", "Often a VPN or a web portal. Fine if it is patched and protected with multi-factor authentication."),
    8443: ("info", "Secure web page (HTTPS)", "Often a device admin page or a VPN portal."),
    500: ("info", "VPN (IPsec)", "A VPN. Fine if it is patched and protected with multi-factor authentication."),
    4500: ("info", "VPN (IPsec)", "A VPN. Fine if it is patched and protected with multi-factor authentication."),
    1194: ("info", "VPN (OpenVPN)", "A VPN. Fine if it is patched and protected with multi-factor authentication."),
}  # fmt: skip

BLOCK_FIX = (
    "Ask your IT provider or integrator to block port {port} on your firewall or router today. If someone needs "
    "this access, use a VPN with multi-factor authentication instead."
)


def classify(host: HostData, kev: dict[str, dict]) -> list[Finding]:
    findings: list[Finding] = []
    for port in host.ports:
        if port in OT_PORTS:
            name = OT_PORTS[port]
            findings.append(Finding(
                f"port:{port}", "critical", f"Industrial control protocol open to the internet ({name}, port {port})",
                "Anyone on the internet can talk to this control device. Many control protocols have no password, "
                "so an outsider may be able to read and change settings.",
                BLOCK_FIX.format(port=port) + " Then check the device settings and change its password.",
                port=port,
            ))  # fmt: skip
        elif port in REMOTE_ACCESS:
            severity, name, what = REMOTE_ACCESS[port]
            findings.append(Finding(
                f"port:{port}", severity, f"{name} open to the internet (port {port})", what,
                BLOCK_FIX.format(port=port) + " Check recent logins and change the passwords on that computer.",
                port=port,
            ))  # fmt: skip
        elif port in OTHER_SERVICES:
            severity, name, what = OTHER_SERVICES[port]
            fix = (
                "Make sure the device behind it is updated and uses multi-factor authentication."
                if severity == "info"
                else f"Find out what answers on port {port}. If it is not needed from the internet, block it on your "
                "firewall. If it is an HMI or a control screen, block it today."
            )
            findings.append(Finding(f"port:{port}", severity, f"{name} (port {port})", what, fix, port=port))
        else:
            findings.append(Finding(
                f"port:{port}", "medium", f"Other open port ({port})",
                "Something answers on this port from the internet.",
                f"Ask your IT provider what uses port {port}. If it is not needed from outside, close it.",
                port=port,
            ))  # fmt: skip

    if "ics" in host.tags:
        findings.append(Finding(
            "tag:ics", "critical", "Internet search engines list this address as an industrial control system",
            "Attackers use these same search engines to find control systems to attack.",
            "Block internet access to the control system today, then check the device settings and passwords.",
        ))  # fmt: skip

    known = sorted(c for c in host.cves if c in kev)
    for cve in known:
        entry = kev[cve]
        findings.append(Finding(
            f"kev:{cve}", "high", f"Known exploited vulnerability {cve}",
            f"{entry.get('vulnerabilityName', cve)} ({entry.get('vendorProject', '')} {entry.get('product', '')}). "
            "CISA has evidence that attackers use this weakness.",
            "Apply the vendor's fix or remove the device from the internet. Ask your integrator or IT provider.",
            cves=[cve],
        ))  # fmt: skip
    others = sorted(c for c in host.cves if c not in kev)
    if others:
        findings.append(Finding(
            "cves:other", "medium", f"{len(others)} possible vulnerabilities reported",
            "Search engines guessed these from software versions; they are not confirmed.",
            "Ask your IT provider to check the software versions on the devices listed and update them.",
            cves=others,
        ))  # fmt: skip

    if not findings:
        findings.append(Finding(
            "none", "info", "Nothing open found at this address",
            "Internet search engines found no open services at this address. That is good news.",
            "Keep it this way: check again after any change to your network or remote access.",
        ))  # fmt: skip
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.port or 0))


def as_dicts(findings: list[Finding]) -> list[dict]:
    return [asdict(f) for f in findings]


def new_findings(current: list[dict], previous: list[dict]) -> list[dict]:
    known = {f["key"] for f in previous}
    return [f for f in current if f["key"] not in known and f["severity"] != "info"]
