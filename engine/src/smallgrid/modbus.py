"""Modbus/TCP decoding (requests and responses carried in one TCP segment)."""

from __future__ import annotations

import struct

PORT = 502

FUNCTIONS = {
    1: "READ_COILS",
    2: "READ_DISCRETE_INPUTS",
    3: "READ_HOLDING_REGISTERS",
    4: "READ_INPUT_REGISTERS",
    5: "WRITE_SINGLE_COIL",
    6: "WRITE_SINGLE_REGISTER",
    7: "READ_EXCEPTION_STATUS",
    8: "DIAGNOSTICS",
    11: "GET_COMM_EVENT_COUNTER",
    12: "GET_COMM_EVENT_LOG",
    15: "WRITE_MULTIPLE_COILS",
    16: "WRITE_MULTIPLE_REGISTERS",
    17: "REPORT_SERVER_ID",
    20: "READ_FILE_RECORD",
    21: "WRITE_FILE_RECORD",
    22: "MASK_WRITE_REGISTER",
    23: "READ_WRITE_MULTIPLE_REGISTERS",
    24: "READ_FIFO_QUEUE",
    43: "READ_DEVICE_IDENTIFICATION",
    90: "VENDOR_PROGRAMMING (UMAS)",
}
OPS = {
    1: "read", 2: "read", 3: "read", 4: "read", 20: "read", 24: "read",
    5: "write", 6: "write", 15: "write", 16: "write", 21: "write", 22: "write", 23: "write",
    7: "diagnostic", 8: "diagnostic", 11: "diagnostic", 12: "diagnostic",
    17: "identify", 43: "identify",
    90: "program",
}  # fmt: skip
DIAGNOSTIC_SUBFUNCTIONS = {1: ("restart", "RESTART_COMMUNICATIONS"), 4: ("stop", "FORCE_LISTEN_ONLY_MODE")}
DEVICE_ID_OBJECTS = {
    0: "vendor",
    1: "product_code",
    2: "revision",
    3: "vendor_url",
    4: "product_name",
    5: "model_name",
    6: "user_application_name",
}


def decode(payload: bytes, request: bool) -> list[dict]:
    """Decode every complete Modbus/TCP ADU in a TCP payload."""
    out, i = [], 0
    while len(payload) - i >= 8:
        _tid, pid, length, unit = struct.unpack_from("!HHHB", payload, i)
        if pid != 0 or not 2 <= length <= 254 or len(payload) - i < 6 + length:
            break
        out.append(_pdu(payload[i + 7 : i + 6 + length], unit, request))
        i += 6 + length
    return out


def _pdu(pdu: bytes, unit: int, request: bool) -> dict:
    fc, body = pdu[0], pdu[1:]
    m = {
        "protocol": "modbus",
        "unit": unit,
        "is_request": request,
        "function": FUNCTIONS.get(fc & 0x7F, f"FUNCTION_{fc & 0x7F}"),
    }
    if fc & 0x80:
        m.update(op="exception", info={"exception_code": body[0] if body else None})
        return m
    if not request:
        m["op"] = "response"
        if fc == 43 and body[:1] == b"\x0e":
            m["info"] = _device_identification(body)
        return m

    m["op"] = OPS.get(fc, "other")
    try:
        if fc in (1, 2, 3, 4, 22):
            m["address"] = _u16(body, 0)
        elif fc == 5:
            m["address"], m["values"] = _u16(body, 0), (1 if _u16(body, 2) == 0xFF00 else 0,)
        elif fc == 6:
            m["address"], m["values"] = _u16(body, 0), (_u16(body, 2),)
        elif fc == 15:
            qty = _u16(body, 2)
            bits = body[5:]
            m["address"] = _u16(body, 0)
            m["values"] = tuple((bits[k // 8] >> (k % 8)) & 1 for k in range(qty))
        elif fc == 16:
            qty = _u16(body, 2)
            m["address"], m["values"] = _u16(body, 0), struct.unpack_from(f"!{qty}H", body, 5)
        elif fc == 23:
            qty = _u16(body, 6)
            m["address"], m["values"] = _u16(body, 4), struct.unpack_from(f"!{qty}H", body, 9)
        elif fc == 8:
            sub = _u16(body, 0)
            m["info"] = {"subfunction": sub}
            if sub in DIAGNOSTIC_SUBFUNCTIONS:
                m["op"], m["function"] = DIAGNOSTIC_SUBFUNCTIONS[sub]
        elif fc == 43 and body[:1] != b"\x0e":
            m["op"] = "other"  # MEI types other than 14 (device identification)
    except (struct.error, IndexError):
        m["info"] = {"malformed": True}
    return m


def _device_identification(body: bytes) -> dict:
    info: dict[str, str] = {}
    try:
        count, i = body[5], 6
        for _ in range(count):
            obj, length = body[i], body[i + 1]
            value = body[i + 2 : i + 2 + length].decode("latin-1").strip()
            info[DEVICE_ID_OBJECTS.get(obj, f"object_{obj}")] = value
            i += 2 + length
    except IndexError:
        pass
    return {"device": info} if info else {}


def _u16(b: bytes, offset: int) -> int:
    return struct.unpack_from("!H", b, offset)[0]
