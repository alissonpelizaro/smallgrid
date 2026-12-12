---
title: Detections
description: The eight detections, D1 to D8 — what triggers each one, how severe it is, how it maps to MITRE ATT&CK for ICS, and what usually explains it.
---

Each detection compares what the engine sees with the [baseline](/docs/engine/usage/#1-learn-a-baseline) and with your [safe limits](/docs/engine/configuration/#cfg-tags). Most have variants, each with its own title and severity. The same alert is not repeated: if it happens again, its count goes up and its last-seen time moves.

| ID | Detection | Severity | MITRE ATT&CK for ICS |
| --- | --- | --- | --- |
| [D1](#d1) | New device, or new connection to control equipment | Medium | — |
| [D2](#d2) | Control command from an unexpected device | High | T0855 |
| [D3](#d3) | Process value outside safe limits, normal range, or in a register that never changes | Critical / High / Medium | T0836 |
| [D4](#d4) | Control command at an unusual hour | Medium | T0855 |
| [D5](#d5) | Program download, restart or stop | Critical / High / Medium | T0843, T0816 |
| [D6](#d6) | Remote access software or remote sessions | High / Medium | T0822, T0886 |
| [D7](#d7) | Network scan or device identification requests | High / Medium | T0846, T0888 |
| [D8](#d8) | Control device reached from, or talking to, the internet | Critical / High | T0883 |

"Internal" and "internet" follow your [`internal_networks`](/docs/engine/configuration/#cfg-internal_networks). A device is a "control device" when it has an industrial role or protocol, in the baseline or in the current capture.

<a id="d1"></a>

## D1 · New device or connection

| Variant | Title | Severity | Fires when |
| --- | --- | --- | --- |
| `device` | New device on the network | Medium | An internal address that is not in the baseline sends traffic |
| `pair` | New connection to control equipment | Medium | Two known internal devices talk for the first time, and one of them is a control device or the port is an industrial protocol |

**Why it matters.** Attackers bring their own devices (a laptop, a small single-board computer) or move from one computer to the next. On a control network, the set of devices and who talks to whom rarely changes.

**Usually explained by.** A vendor laptop during maintenance, a replaced device with a new address, a new HMI or historian. Confirm, then [re-learn](/docs/engine/usage/#keep-the-baseline-current) after planned changes.

<a id="d2"></a>

## D2 · Control command from an unexpected device

| Variant | Title | Severity | Fires when |
| --- | --- | --- | --- |
| `writer` | Control command from an unexpected device | High | A device sends a write command to a controller, over a protocol, and that pair never wrote in the baseline |

Write commands are Modbus functions 5, 6, 15, 16, 21, 22 and 23, and DNP3 WRITE, SELECT, OPERATE, DIRECT_OPERATE and DIRECT_OPERATE_NR.

**Why it matters.** Normally only the HMI or SCADA server changes setpoints and starts pumps. A write from anywhere else is how attackers changed values at water utilities with exposed PLCs. ATT&CK T0855, Unauthorized Command Message.

**Usually explained by.** An engineering workstation used for a planned change, or a new HMI.

<a id="d3"></a>

## D3 · Process value out of bounds

| Variant | Title | Severity | Fires when |
| --- | --- | --- | --- |
| `limit` | Process value set outside its safe limits | Critical | A written value is below `min` or above `max` of a [tag](/docs/engine/configuration/#cfg-tags) |
| `range` | Process value set outside its normal range | High | A written value is outside the range learned for that register, with a margin of 25% of the range (at least 1) |
| `new` | Value changed in a register that never changes | Medium | A write touches a register that was never written in the baseline and has no tag (one alert per device and unit) |

Applies to Modbus writes whose values are decoded (functions 5, 6, 15, 16, 23). Each register in a multiple write is checked.

**Why it matters.** This is the detection closest to physical harm: a chemical dose raised a hundredfold, a tank high-level setpoint pushed past overflow. ATT&CK T0836, Modify Parameter.

**Usually explained by.** A new operating range after a process change. If a value legitimately moves a lot, give it a tag with explicit limits.

<a id="d4"></a>

## D4 · Command at an unusual hour

| Variant | Title | Severity | Fires when |
| --- | --- | --- | --- |
| `hour` | Control command at an unusual hour | Medium | A device that normally writes to a controller does so at a local hour when it never wrote, nor in the hour before or after |

Needs at least 24 hours of baseline, and uses the [time zone](/docs/engine/configuration/#cfg-timezone) of your site configuration. A device that never wrote at all raises D2 instead.

**Why it matters.** Stolen credentials are often used at night, when nobody watches the HMI. ATT&CK T0855.

**Usually explained by.** A night callout or a seasonal schedule not covered by the baseline period.

<a id="d5"></a>

## D5 · Program download, restart or stop

| Variant | Title | Severity if new | Fires on |
| --- | --- | --- | --- |
| `program` | Device program changed or loaded | High | Modbus function 90 (vendor programming); DNP3 INITIALIZE_DATA, INITIALIZE_APPL, START_APPL, SAVE_CONFIG, file operations and ACTIVATE_CONFIG |
| `restart` | Control device restarted | Critical | Modbus diagnostics "restart communications" (function 8, subfunction 1); DNP3 COLD_RESTART and WARM_RESTART |
| `stop` | Control device stopped | Critical | Modbus diagnostics "force listen only mode" (function 8, subfunction 4); DNP3 STOP_APPL |

If the same device sent the same command to the same controller during the baseline, the alert is Medium instead.

**Why it matters.** Changing a controller's logic or knocking it offline is how an attacker takes control or causes an outage. ATT&CK T0843, Program Download, and T0816, Device Restart/Shutdown.

**Usually explained by.** Planned maintenance by the integrator. Ask before assuming.

<a id="d6"></a>

## D6 · Remote access

| Variant | Title | Severity | Fires when |
| --- | --- | --- | --- |
| `tool` | Remote access software in use | High on a control device, Medium elsewhere | A device looks up or connects to a known remote access service (TeamViewer, AnyDesk, ScreenConnect, Splashtop, and [others](/docs/reference/protocols/#remote-access-tools)) and did not in the baseline |
| `inbound` | Remote access from the internet | High | An internet address connects to an internal device on a remote access port: SSH (22), Telnet (23), RDP (3389), VNC (5900–5903), TeamViewer (5938), AnyDesk (6568) |
| `internal` | New remote access session | Medium | A new remote access connection between two known internal devices |

**Why it matters.** Remote access is the most common way into small water systems. The incidents at Oldsmar (as reported) and Muleshoe both involved remote access to the HMI. ATT&CK T0822, External Remote Services, and T0886, Remote Services.

**Usually explained by.** Vendor support sessions. If remote access is needed, it should be known, limited and protected with multi-factor authentication.

<a id="d7"></a>

## D7 · Scan or reconnaissance

| Variant | Title | Severity | Fires when |
| --- | --- | --- | --- |
| `scan` | Network scan | High if industrial ports were probed, Medium otherwise | A device contacts at least [`scan_threshold`](/docs/engine/configuration/#cfg-scan_threshold) different internal hosts within [`scan_window`](/docs/engine/configuration/#cfg-scan_window) seconds |
| `identify` | Device asked for make, model and firmware | Medium | A device that did not do so in the baseline sends Modbus "read device identification" (function 43, MEI 14) or "report server id" (function 17) |

**Why it matters.** Before attacking, intruders map the network and identify controllers to find matching exploits. ATT&CK T0846, Remote System Discovery, and T0888, Remote System Information Discovery.

**Usually explained by.** Asset management or vulnerability scanning tools, an integrator's software.

<a id="d8"></a>

## D8 · Internet exposure

| Variant | Title | Severity | Fires when |
| --- | --- | --- | --- |
| `inbound` | Control device reached from the internet | Critical | An internet address connects to a control device, or to an industrial protocol port, and that pair is not in the baseline |
| `outbound` | Control device talking to the internet | High | A control device connects to an internet address it did not talk to in the baseline |

**Why it matters.** A controller reachable from the internet can be found by search engines within hours. That is how PLCs at U.S. water utilities were taken over in 2023. ATT&CK T0883, Internet Accessible Device.

**Usually explained by.** A cellular modem or a vendor cloud service. Both should be known and justified. The [Community exposure check](/docs/community/exposure/) shows what the internet sees from the outside.

## Reading an alert

Each alert, in every report format, carries:

- **What happened**: the devices, function, register and value involved.
- **Why it matters**: the risk for a water system.
- **What to do now**: numbered steps, safest first, ending with who to report to.
- **Evidence**: detection id, variant, first and last seen, count, ATT&CK technique and the structured facts behind the text (in JSON).

See [reports and file formats](/docs/engine/reports/).
