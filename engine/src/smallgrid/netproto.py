"""IT protocol helpers: DNS query names, TLS SNI and remote-access software names."""

from __future__ import annotations

import struct

# Domains used by common remote-access tools. A match on a DNS query or TLS SNI means the tool is in use.
REMOTE_ACCESS_DOMAINS = {
    "teamviewer.com": "TeamViewer",
    "anydesk.com": "AnyDesk",
    "net.anydesk.com": "AnyDesk",
    "screenconnect.com": "ScreenConnect",
    "connectwise.com": "ConnectWise",
    "splashtop.com": "Splashtop",
    "logmein.com": "LogMeIn",
    "logme.in": "LogMeIn",
    "gotoassist.com": "GoTo Assist",
    "remotepc.com": "RemotePC",
    "rustdesk.com": "RustDesk",
    "bomgar.com": "BeyondTrust (Bomgar)",
    "beyondtrustcloud.com": "BeyondTrust",
    "atera.com": "Atera",
    "dwservice.net": "DWService",
    "getscreen.me": "Getscreen",
    "supremocontrol.com": "Supremo",
    "ammyy.com": "Ammyy Admin",
    "netsupportsoftware.com": "NetSupport",
}


def remote_access_tool(name: str) -> str | None:
    labels = name.lower().rstrip(".").split(".")
    for i in range(len(labels) - 1):
        if tool := REMOTE_ACCESS_DOMAINS.get(".".join(labels[i:])):
            return tool
    return None


def dns_query(payload: bytes) -> str | None:
    """Return the first question name of a DNS query (not of a response)."""
    if len(payload) < 13:
        return None
    flags, qdcount = struct.unpack_from("!HH", payload, 2)
    if flags & 0x8000 or qdcount == 0:
        return None
    labels, i = [], 12
    while i < len(payload):
        n = payload[i]
        if n == 0:
            return ".".join(labels).lower() or None
        if n & 0xC0:
            return None
        labels.append(payload[i + 1 : i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    return None


def tls_sni(payload: bytes) -> str | None:
    """Return the server name of a TLS ClientHello carried in one TCP segment."""
    if len(payload) < 44 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        i = 43  # record header (5) + handshake header (4) + version (2) + random (32)
        i += 1 + payload[i]  # session id
        i += 2 + struct.unpack_from("!H", payload, i)[0]  # cipher suites
        i += 1 + payload[i]  # compression methods
        end = min(i + 2 + struct.unpack_from("!H", payload, i)[0], len(payload))
        i += 2
        while i + 4 <= end:
            ext_type, ext_len = struct.unpack_from("!HH", payload, i)
            i += 4
            if ext_type == 0:  # server_name: list length (2), name type (1), name length (2), name
                name_len = struct.unpack_from("!H", payload, i + 3)[0]
                return payload[i + 5 : i + 5 + name_len].decode("ascii", "replace").lower()
            i += ext_len
    except (IndexError, struct.error):
        return None
    return None
