"""DNP3 decoding: link layer, transport header and application function code.

Only the first fragment of each application message is read: that is where the function code is.
Object headers are not decoded yet, so DNP3 writes carry no address/values.
"""

from __future__ import annotations

import struct

PORT = 20000

FUNCTIONS = {
    0: "CONFIRM", 1: "READ", 2: "WRITE", 3: "SELECT", 4: "OPERATE", 5: "DIRECT_OPERATE",
    6: "DIRECT_OPERATE_NR", 7: "IMMED_FREEZE", 8: "IMMED_FREEZE_NR", 9: "FREEZE_CLEAR",
    10: "FREEZE_CLEAR_NR", 11: "FREEZE_AT_TIME", 12: "FREEZE_AT_TIME_NR", 13: "COLD_RESTART",
    14: "WARM_RESTART", 15: "INITIALIZE_DATA", 16: "INITIALIZE_APPL", 17: "START_APPL",
    18: "STOP_APPL", 19: "SAVE_CONFIG", 20: "ENABLE_UNSOLICITED", 21: "DISABLE_UNSOLICITED",
    22: "ASSIGN_CLASS", 23: "DELAY_MEASURE", 24: "RECORD_CURRENT_TIME", 25: "OPEN_FILE",
    26: "CLOSE_FILE", 27: "DELETE_FILE", 28: "GET_FILE_INFO", 29: "AUTHENTICATE_FILE",
    30: "ABORT_FILE", 31: "ACTIVATE_CONFIG", 32: "AUTHENTICATE_REQ", 33: "AUTH_REQ_NO_ACK",
    129: "RESPONSE", 130: "UNSOLICITED_RESPONSE", 131: "AUTHENTICATE_RESP",
}  # fmt: skip
OPS = {
    1: "read",
    2: "write", 3: "write", 4: "write", 5: "write", 6: "write",
    13: "restart", 14: "restart",
    18: "stop",
    15: "program", 16: "program", 17: "program", 19: "program",
    25: "program", 26: "program", 27: "program", 29: "program", 30: "program", 31: "program",
    23: "diagnostic", 24: "diagnostic", 28: "diagnostic",
}  # fmt: skip


def crc(data: bytes) -> int:
    """CRC-16/DNP (poly 0x3D65, reflected, inverted)."""
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ 0xA6BC if value & 1 else value >> 1
    return ~value & 0xFFFF


def decode(payload: bytes) -> list[dict]:
    """Decode every complete DNP3 link frame in a TCP/UDP payload."""
    out, i = [], 0
    while len(payload) - i >= 10:
        if payload[i] != 0x05 or payload[i + 1] != 0x64 or payload[i + 2] < 5:
            break
        n = payload[i + 2] - 5  # user data bytes, without CRCs
        dst, src = struct.unpack_from("<HH", payload, i + 4)
        size = 10 + n + 2 * ((n + 15) // 16)
        if len(payload) - i < size:
            break
        user = _strip_crcs(payload[i + 10 : i + size], n)
        i += size
        if n < 3 or not user[0] & 0x40:  # link-only frame, or not the first transport fragment
            continue
        fc = user[2]
        request = fc < 129
        m = {
            "protocol": "dnp3",
            "unit": dst if request else src,
            "is_request": request,
            "function": FUNCTIONS.get(fc, f"FUNCTION_{fc}"),
            "op": OPS.get(fc, "other") if request else "response",
            "info": {"src_address": src, "dst_address": dst},
        }
        if not request and len(user) >= 5:
            m["info"]["iin"] = user[3:5].hex()
            m["info"]["device_restart"] = bool(user[3] & 0x80)
        out.append(m)
    return out


def _strip_crcs(block: bytes, n: int) -> bytes:
    out, pos = bytearray(), 0
    while len(out) < n:
        chunk = min(16, n - len(out))
        out += block[pos : pos + chunk]
        pos += chunk + 2
    return bytes(out)
