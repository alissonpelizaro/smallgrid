---
title: Engine overview
description: What the SmallGrid engine does, how it turns captured traffic into plain-language alerts, and what it does not do.
---

The engine is a passive network monitor for small water and wastewater control systems. It reads a copy of the control network traffic, builds an inventory of the devices it sees, learns what normal operation looks like and raises an alert when something falls outside it. Every alert comes with a plain-language explanation and next steps.

> [!IMPORTANT]
> The engine never sends anything to the monitored network. It reads capture files. It does not scan, poll, probe or block, so it cannot disturb a PLC or slow down the process.

## What it does

- **Inventory.** Lists every device that talks on the network: IP and MAC address, maker (from the MAC address), role (PLC, HMI, RTU, SCADA master…), the services it offers, who it talks to, and its make, model and firmware when a device announces them.
- **Baseline.** Learns, from a quiet period, which devices talk to each other, which ones send control commands to which controllers, the range of values written to each register, and the hours when commands are normally sent.
- **Detections.** Compares new traffic with the baseline and with safe limits you set. Eight detections cover new devices, unexpected commands, dangerous setpoints, off-hours changes, program downloads and restarts, remote access, scans and internet exposure. See [detections](/docs/engine/detections/).
- **Reports.** A terminal summary, a self-contained HTML report for the operator, and JSON and CSV for other tools. See [reports](/docs/engine/reports/).

## How it works

```text
capture files ─▶ decode ─▶ events ─▶ inventory ─▶ baseline ─▶ detections ─▶ report
(pcap, pcapng)   Ethernet   host        who is      what is       D1–D8        text, HTML,
                 IPv4       conn        who         normal                     JSON, CSV
                 TCP, UDP   listen
                            ot (Modbus, DNP3)
                            dns, tls
```

1. **Decode.** Frames are read from pcap or pcapng files and decoded down to TCP and UDP. Link types: Ethernet (with VLAN tags), Linux cooked capture and raw IP.
2. **Events.** Packets become a small set of normalized events:

   | Event | Emitted when |
   | --- | --- |
   | `host` | A device is seen for the first time |
   | `conn` | A new client/server pair is seen (TCP handshake or first UDP packet) |
   | `listen` | A device answers on a service port |
   | `ot` | A Modbus/TCP or DNP3 request or response is decoded: function, unit, addresses, values |
   | `dns` | A DNS query is seen |
   | `tls` | A TLS connection names its server (SNI) |

3. **Inventory.** Each event updates the device list and assigns roles. A device that serves Modbus is a PLC or RTU; one that sends Modbus requests is an HMI or SCADA client; DNP3 outstations and masters are recognized the same way. Devices with industrial roles or protocols are in the **OT** zone; the rest are **IT**.
4. **Baseline.** During learning, the engine records talkers, write paths, value ranges, write hours, programming commands, identification requests, internet peers and remote access tools. The baseline is saved as JSON so you can review it.
5. **Detect and explain.** After learning, every event is checked against the baseline and your safe limits. Repeated alerts are merged, with a count and the last time seen.

## What it does not do

- **It does not block anything.** It is a monitor, not a firewall or an intrusion prevention system.
- **It does not replace basic hygiene.** Changing default passwords, removing internet exposure and keeping backups still matter most. The [self-check](/docs/community/self-check/) helps with those.
- **It does not watch live yet.** v0.1 works on capture files. You can schedule it to analyze files as they are written (see the [usage guide](/docs/engine/usage/#run-it-every-day)). A live sensor is on the [roadmap](/docs/project/roadmap/).

## Limitations of v0.1

- Capture files only; no live capture.
- IPv4 only. Modbus and DNP3 messages split across several TCP segments are skipped.
- DNP3 object headers are not decoded, so DNP3 writes are checked for who sent them and when, but not for their values.
- Remote access tools are recognized by the names they look up (DNS) or connect to (TLS). A tool that connects by IP address only is missed, unless it uses a known remote access port.
- Alerts are not stored between runs. Each run reports what it saw.

## Requirements

Python 3.11 or newer, nothing else. The engine has no third-party runtime dependencies, which keeps it easy to audit and to run on an old laptop or a small fanless PC.
