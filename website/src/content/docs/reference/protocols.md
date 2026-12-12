---
title: Protocols, ports and formats
description: Capture formats and link types the engine reads, the protocols it decodes, the industrial and remote access ports it recognizes, and the remote access tools it detects.
---

## Capture files

| Format | Details |
| --- | --- |
| pcap | Microsecond and nanosecond timestamps, either byte order |
| pcapng | Several interfaces in one file, each with its own link type and timestamp resolution |

| Link type | Number | Typical source |
| --- | --- | --- |
| Ethernet | 1 | Mirror ports, TAPs, most captures. 802.1Q and 802.1ad VLAN tags are removed. |
| Linux cooked capture (SLL) | 113 | `tcpdump -i any` on Linux |
| Raw IP | 101 | Some firewalls and VPN interfaces |

Everything is read down to TCP and UDP over IPv4. IPv6, other link types and IP fragments after the first are skipped. Pass the files in time order; see [Capture](/docs/engine/capture/#order-and-naming).

## Decoded protocols

| Protocol | Where | What the engine reads |
| --- | --- | --- |
| Modbus/TCP | TCP 502 | Every complete request and response in a segment: unit id, function code, address, written values, exception codes, and device identification answers (vendor, product code, revision, model) |
| DNP3 | TCP or UDP 20000 | Link layer, transport header and the application function code of the first fragment. Object headers are not decoded yet, so DNP3 writes carry no address or values. |
| DNS | UDP 53 | The name asked for in each query |
| TLS | Any TCP port | The server name (SNI) in a ClientHello sent in one segment |
| Everything else | TCP, UDP | Who talks to whom, on which port, who listens on which port |

### Modbus function codes

| Codes | Treated as |
| --- | --- |
| 1, 2, 3, 4, 20, 24 | Read |
| 5, 6, 15, 16, 21, 22, 23 | Write: checked by [D2](/docs/engine/detections/#d2), [D3](/docs/engine/detections/#d3), [D4](/docs/engine/detections/#d4) |
| 7, 8, 11, 12 | Diagnostic; 8 with sub-function 1 is a **restart**, with sub-function 4 a **stop** ([D5](/docs/engine/detections/#d5)) |
| 17, 43 | Identify: asks for make, model and firmware ([D7](/docs/engine/detections/#d7)) |
| 90 | Program: vendor programming (Schneider UMAS) ([D5](/docs/engine/detections/#d5)) |

Coil values are recorded as 0 or 1; register values as numbers, before any scaling. Configure [safe limits](/docs/engine/configuration/#cfg-tags) in the same raw units.

### DNP3 function codes

| Codes | Treated as |
| --- | --- |
| 1 | Read |
| 2–6 | Write, select, operate, direct operate |
| 13, 14 | Cold and warm **restart** |
| 18 | **Stop** application |
| 15, 16, 17, 19, 25–27, 29–31 | **Program**: initialize, start application, save or activate configuration, file transfer |
| 23, 24, 28 | Diagnostic |

<a id="industrial-ports"></a>

## Industrial ports

These ports mark industrial protocols. A device that uses one is treated as control equipment by [D1](/docs/engine/detections/#d1), [D7](/docs/engine/detections/#d7) and [D8](/docs/engine/detections/#d8). In Community, any of them open to the internet is a [critical finding](/docs/community/exposure/#how-findings-are-classified).

| Port | Protocol | Common in |
| --- | --- | --- |
| 502 | Modbus/TCP | PLCs and RTUs of almost every maker |
| 20000 | DNP3 | RTUs and SCADA telemetry, water and power |
| 102 | S7comm (ISO-TSAP) | Siemens PLCs |
| 44818 | EtherNet/IP (CIP) | Rockwell / Allen-Bradley PLCs |
| 2404 | IEC 60870-5-104 | Telemetry, more common outside the US |
| 47808 | BACnet/IP | Building automation, pump station HVAC |
| 4840 | OPC UA | Modern HMIs and data servers |
| 1911 | Niagara Fox | Tridium Niagara building and plant controllers |
| 4911 | Niagara Fox over TLS | Same, encrypted |
| 9600 | Omron FINS | Omron PLCs |
| 18245 | GE SRTP | GE PLCs |
| 20256 | Unitronics PCOM | Unitronics Vision PLCs, the target of the 2023 attacks on water utilities |

Only Modbus and DNP3 are decoded. The others are recognized by port, named in the inventory, and watched as connections.

<a id="remote-access-ports"></a>

## Remote access ports

Sessions on these ports are remote access: [D6](/docs/engine/detections/#d6) `inbound` when they come from the internet, `internal` when two internal devices start one for the first time.

| Port | Service |
| --- | --- |
| 22 | SSH |
| 23 | Telnet |
| 3389 | Remote Desktop (RDP) |
| 5900–5903 | VNC |
| 5938 | TeamViewer |
| 6568 | AnyDesk |

<a id="remote-access-tools"></a>

## Remote access tools

Most remote control tools connect out to their vendor's cloud, so no inbound port is ever open. The engine recognizes them by the server names they look up (DNS) or connect to (TLS SNI), including any subdomain. A match raises [D6](/docs/engine/detections/#d6) `tool`: high on a control device, medium elsewhere.

| Tool | Domains |
| --- | --- |
| TeamViewer | teamviewer.com |
| AnyDesk | anydesk.com, net.anydesk.com |
| ScreenConnect | screenconnect.com |
| ConnectWise | connectwise.com |
| Splashtop | splashtop.com |
| LogMeIn | logmein.com, logme.in |
| GoTo Assist | gotoassist.com |
| RemotePC | remotepc.com |
| RustDesk | rustdesk.com |
| BeyondTrust (Bomgar) | bomgar.com, beyondtrustcloud.com |
| Atera | atera.com |
| DWService | dwservice.net |
| Getscreen | getscreen.me |
| Supremo | supremocontrol.com |
| Ammyy Admin | ammyy.com |
| NetSupport | netsupportsoftware.com |

The list is in `engine/src/smallgrid/netproto.py`. Adding a tool is a good [first contribution](/docs/project/contributing/).

## Device makers

The inventory names a device's maker from the first half of its MAC address, for a short list of industrial and lab hardware: Rockwell Automation, Schneider Electric (Modicon, Telemecanique), Siemens, Moxa, Phoenix Contact, WAGO, Beckhoff, Hirschmann, Digi International, PC Engines, Raspberry Pi and VMware. Locally administered addresses are marked as such; unknown makers stay blank. The list is in `engine/src/smallgrid/inventory.py`.

## Device roles

| Role | Means |
| --- | --- |
| PLC/RTU (Modbus server) | Answers Modbus requests |
| HMI/SCADA (Modbus client) | Sends Modbus reads and writes |
| RTU (DNP3 outstation) | Answers DNP3 requests |
| SCADA master (DNP3) | Sends DNP3 requests |
| Sends programming/restart commands | Sent a program, restart or stop command |
| Asks devices for make/model/firmware | Sent an identification request |

A device with any of these roles, or that speaks Modbus or DNP3, is in the **OT** zone; everything else is **IT**.
