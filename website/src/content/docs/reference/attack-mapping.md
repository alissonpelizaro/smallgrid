---
title: MITRE ATT&CK for ICS mapping
description: Which MITRE ATT&CK for ICS technique each SmallGrid detection maps to, the tactic it belongs to, and what is not covered.
---

[MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/) is a public catalog of how attackers operate against industrial control systems. Each engine alert that matches a technique carries its id and a link, so an integrator, a state program, CISA or an incident responder can read the alert in a shared language.

The mapping describes what the alert *looks like*, not proof of intent: a new remote session can be a vendor doing their job.

## By detection

| Detection | Variant | Technique | Tactic |
| --- | --- | --- | --- |
| [D1](/docs/engine/detections/#d1) | `device`, `pair` | — | — |
| [D2](/docs/engine/detections/#d2) | `writer` | [T0855](#t0855) Unauthorized Command Message | Impair Process Control |
| [D3](/docs/engine/detections/#d3) | `limit`, `range`, `new` | [T0836](#t0836) Modify Parameter | Impair Process Control |
| [D4](/docs/engine/detections/#d4) | `hour` | [T0855](#t0855) Unauthorized Command Message | Impair Process Control |
| [D5](/docs/engine/detections/#d5) | `program` | [T0843](#t0843) Program Download | Lateral Movement |
| [D5](/docs/engine/detections/#d5) | `restart`, `stop` | [T0816](#t0816) Device Restart/Shutdown | Inhibit Response Function |
| [D6](/docs/engine/detections/#d6) | `tool`, `inbound` | [T0822](#t0822) External Remote Services | Initial Access |
| [D6](/docs/engine/detections/#d6) | `internal` | [T0886](#t0886) Remote Services | Initial Access, Lateral Movement |
| [D7](/docs/engine/detections/#d7) | `scan` | [T0846](#t0846) Remote System Discovery | Discovery |
| [D7](/docs/engine/detections/#d7) | `identify` | [T0888](#t0888) Remote System Information Discovery | Discovery |
| [D8](/docs/engine/detections/#d8) | `inbound` | [T0883](#t0883) Internet Accessible Device | Initial Access |
| [D8](/docs/engine/detections/#d8) | `outbound` | — | — |

D1 and D8 `outbound` carry no technique on purpose: a new device or a device calling out is a fact worth checking, but it fits several techniques or none.

## By technique

<a id="t0855"></a>

### T0855 · Unauthorized Command Message

A command sent to a control device by someone who should not send it, or at a time it should not be sent. The Oldsmar 2021 event, as originally reported, and the Muleshoe 2024 tank overflow both ended in commands like these.

**SmallGrid:** [D2](/docs/engine/detections/#d2) fires when a device that never wrote to a PLC starts writing to it; [D4](/docs/engine/detections/#d4) when commands arrive at an hour they never did. · [attack.mitre.org/techniques/T0855](https://attack.mitre.org/techniques/T0855/)

<a id="t0836"></a>

### T0836 · Modify Parameter

Changing a setpoint, alarm limit or other value a process depends on, such as chlorine dosing or a tank level.

**SmallGrid:** [D3](/docs/engine/detections/#d3) compares every decoded write with your safe limits (critical), with the range seen in the baseline (high), and flags writes to registers that never changed (medium). · [attack.mitre.org/techniques/T0836](https://attack.mitre.org/techniques/T0836/)

<a id="t0843"></a>

### T0843 · Program Download

Loading new logic into a controller. Legitimate during maintenance; a way to take over the process otherwise.

**SmallGrid:** [D5](/docs/engine/detections/#d5) `program`, from Modbus function 90 and the DNP3 file, application and configuration functions. · [attack.mitre.org/techniques/T0843](https://attack.mitre.org/techniques/T0843/)

<a id="t0816"></a>

### T0816 · Device Restart/Shutdown

Restarting or stopping a controller to stop the process or hide what was done.

**SmallGrid:** [D5](/docs/engine/detections/#d5) `restart` and `stop`, critical unless the same command is in the baseline. · [attack.mitre.org/techniques/T0816](https://attack.mitre.org/techniques/T0816/)

<a id="t0822"></a>

### T0822 · External Remote Services

Getting in through remote access meant for staff and vendors: VPNs, remote desktop, remote control tools. The way into most of the small water system incidents on record.

**SmallGrid:** [D6](/docs/engine/detections/#d6) `tool` sees [remote access software](/docs/reference/protocols/#remote-access-tools) in DNS and TLS traffic; `inbound` sees remote access sessions from the internet. · [attack.mitre.org/techniques/T0822](https://attack.mitre.org/techniques/T0822/)

<a id="t0886"></a>

### T0886 · Remote Services

Using remote desktop, VNC, SSH or Telnet inside the network to move from one computer to another.

**SmallGrid:** [D6](/docs/engine/detections/#d6) `internal`, a remote session between internal devices that never had one. · [attack.mitre.org/techniques/T0886](https://attack.mitre.org/techniques/T0886/)

<a id="t0846"></a>

### T0846 · Remote System Discovery

Finding what is on the network, usually by scanning.

**SmallGrid:** [D7](/docs/engine/detections/#d7) `scan`, one device reaching many internal addresses in a short window (see [`scan_threshold`](/docs/engine/configuration/#cfg-scan_threshold)). · [attack.mitre.org/techniques/T0846](https://attack.mitre.org/techniques/T0846/)

<a id="t0888"></a>

### T0888 · Remote System Information Discovery

Asking a device for its maker, model and firmware, to pick an exploit.

**SmallGrid:** [D7](/docs/engine/detections/#d7) `identify`, from Modbus functions 17 and 43 sent by a device that never asked before. · [attack.mitre.org/techniques/T0888](https://attack.mitre.org/techniques/T0888/)

<a id="t0883"></a>

### T0883 · Internet Accessible Device

A control device that anyone on the internet can reach. The 2023 Unitronics PLC attacks on water utilities went straight through exposed devices with default passwords.

**SmallGrid:** [D8](/docs/engine/detections/#d8) `inbound` in the engine; on the outside, the Community [exposure check](/docs/community/exposure/) finds the same problem without any hardware. · [attack.mitre.org/techniques/T0883](https://attack.mitre.org/techniques/T0883/)

## Not covered

SmallGrid watches the control network passively, from a copy of its traffic. It does not see:

- What happens on a computer that does not show on the network: malware on the HMI, USB drives, local logins (*Execution*, *Persistence*, most of *Evasion*).
- Encrypted content. TLS and VPN traffic is seen as connections and server names, not commands.
- Protocols it does not decode. Other industrial protocols are recognized by port and inventoried, but their commands are not read. See [Protocols](/docs/reference/protocols/).
- Physical attacks and insiders who use the HMI exactly as they always do.

That is why the [Community self-check](/docs/community/self-check/) covers passwords, backups, plans and training: monitoring is one layer, not the whole job.
