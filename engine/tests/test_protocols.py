import random
import struct

from smallgrid import dnp3, modbus, netproto
from smallgrid.lab import (
    dns_query,
    dnp3_request,
    dnp3_response,
    mb,
    mb_devid_resp,
    mb_diag,
    mb_read,
    mb_write,
    mb_write_multi,
    tls_client_hello,
)


def test_dnp3_crc_check_value():
    assert dnp3.crc(b"123456789") == 0xEA82  # CRC-16/DNP catalogue check value


def test_dnp3_request_and_response():
    objects = b"\x3c\x01\x06" * 8  # long enough to span two 16-byte blocks
    [req] = dnp3.decode(dnp3_request(3, 13, objects, dst=10, src=1))
    assert req["function"] == "COLD_RESTART" and req["op"] == "restart"
    assert req["is_request"] and req["unit"] == 10

    [resp] = dnp3.decode(dnp3_response(3, iin=b"\x80\x00", dst=1, src=10))
    assert resp["op"] == "response" and resp["unit"] == 10
    assert resp["info"]["device_restart"] is True


def test_dnp3_two_frames_and_truncation():
    frames = dnp3_request(1, 1, b"\x3c\x01\x06") + dnp3_request(2, 5, b"\x0c\x01")
    assert [m["function"] for m in dnp3.decode(frames)] == ["READ", "DIRECT_OPERATE"]
    assert dnp3.decode(frames[:-3]) == [dnp3.decode(frames)[0]]


def test_modbus_requests():
    [read] = modbus.decode(mb_read(1, 1, 0, 10), request=True)
    assert (read["op"], read["address"]) == ("read", 0)

    [write] = modbus.decode(mb_write(2, 1, 10, 150), request=True)
    assert (write["op"], write["address"], write["values"]) == ("write", 10, (150,))

    [multi] = modbus.decode(mb_write_multi(3, 1, 100, [1, 2, 3]), request=True)
    assert (multi["address"], multi["values"]) == (100, (1, 2, 3))

    coils = mb(4, 1, struct.pack("!BHHBB", 15, 20, 4, 1, 0b0101))
    assert modbus.decode(coils, request=True)[0]["values"] == (1, 0, 1, 0)

    [diag] = modbus.decode(mb_diag(5, 1, 1), request=True)
    assert (diag["op"], diag["function"]) == ("restart", "RESTART_COMMUNICATIONS")


def test_modbus_responses():
    [devid] = modbus.decode(mb_devid_resp(1, 1, {0: "Acme", 1: "PLC-9", 2: "v1.2"}), request=False)
    assert devid["info"]["device"] == {"vendor": "Acme", "product_code": "PLC-9", "revision": "v1.2"}

    exception = mb(2, 1, bytes([0x86, 0x02]))
    assert modbus.decode(exception, request=False)[0]["op"] == "exception"


def test_modbus_multiple_adus_and_garbage():
    two = mb_read(1, 1, 0, 1) + mb_write(2, 1, 5, 7)
    assert [m["op"] for m in modbus.decode(two, request=True)] == ["read", "write"]
    assert modbus.decode(two[:-1], request=True)[-1]["op"] == "read"  # truncated second ADU is skipped
    assert modbus.decode(b"GET / HTTP/1.1\r\n", request=True) == []


def test_dns_and_tls():
    assert netproto.dns_query(dns_query(7, "Router15.TeamViewer.com")) == "router15.teamviewer.com"
    assert netproto.tls_sni(tls_client_hello("updates.example.net", random.Random(1))) == "updates.example.net"
    assert netproto.tls_sni(b"\x16\x03\x03\x00\x04\x02\x00\x00\x00") is None


def test_remote_access_tool_matching():
    assert netproto.remote_access_tool("router15.teamviewer.com") == "TeamViewer"
    assert netproto.remote_access_tool("relay-1.net.anydesk.com.") == "AnyDesk"
    assert netproto.remote_access_tool("teamviewer.com.example.org") is None
    assert netproto.remote_access_tool("www.microsoft.com") is None
