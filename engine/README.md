# SmallGrid Engine

[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)
[![MITRE ATT&CK for ICS](https://img.shields.io/badge/MITRE%20ATT%26CK-ICS-red)](https://attack.mitre.org/matrices/ics/)

Passive network monitoring for small water and wastewater systems, the ones that run critical
services without a security team.

SmallGrid listens to a copy of the plant network traffic (a SPAN port or a network TAP), learns what
normal looks like, and tells the operator in plain language when something changes: a new device,
a command from an unexpected computer, a chemical setpoint pushed out of its safe range, remote
access software on the HMI, a PLC reachable from the internet. Each alert says what happened, why
it matters, and what to do now.

**SmallGrid never sends anything to your equipment.** It only reads captured traffic.

> Status: early (v0.1). It works on capture files (pcap/pcapng). Live capture on a sensor appliance
> and Zeek/ICSNPP input come next (see the roadmap below).

## Quick start

Requires Python 3.11+. No third-party dependencies.

```bash
uv sync                      # or: pip install -e .
uv run smallgrid lab         # generate the synthetic lab, run every scenario, print a scorecard
```

```
SCENARIO                  INSPIRED BY                                   EXPECTED        FIRED           RESULT
normal                    -                                             -               -               PASS
s1_remote_setpoint        Oldsmar, FL (2021)                            D3 D6 D8        D3 D6 D8        PASS
s2_internet_plc_write     Unitronics PLCs at US water utilities (2023)  D2 D3 D8        D2 D3 D8        PASS
s3_remote_hmi_overflow    Muleshoe, TX (2024)                           D3 D4 D6 D8     D3 D4 D6 D8     PASS
...
```

Open `lab-out/s1_remote_setpoint.html` to see what an operator would receive.

## Use it on your own captures

```bash
# 1. Learn normal behavior from a quiet period (24 h minimum, a week is better)
smallgrid learn normal-week.pcap -o baseline.json --config site.toml

# 2. Check new traffic against it
smallgrid analyze today.pcap --baseline baseline.json --config site.toml --html report.html

# Or learn from the first hours of a single long capture
smallgrid analyze long.pcap --learn-hours 48

# List the devices seen
smallgrid inventory capture.pcap --csv assets.csv
```

`analyze` exits with code 1 when there is a high or critical alert, so it can run from cron or CI.

### Site configuration (optional)

```toml
timezone = "America/Chicago"            # used for "unusual hour" checks
internal_networks = ["10.0.0.0/8", "192.168.0.0/16"]   # default: RFC 1918 ranges

[[tags]]                                 # safe limits for process values
name = "Chlorine dosing setpoint (mg/L x100)"
host = "10.10.0.20"                      # PLC address
unit = 1                                 # Modbus unit id (omit to match any)
address = 10                             # protocol (0-based) register address
min = 100
max = 300
```

## What it detects

| ID | Detection | MITRE ATT&CK for ICS |
| --- | --- | --- |
| D1 | New device, or new connection to control equipment | - |
| D2 | Write command from a device that never wrote to that controller | T0855 Unauthorized Command Message |
| D3 | Value written outside the operator's safe limits, outside the learned range, or to a register that never changes | T0836 Modify Parameter |
| D4 | Write at an hour when writes never happen (needs 24 h of baseline) | T0855 Unauthorized Command Message |
| D5 | Program download, restart or stop (Modbus diagnostics, vendor programming function 90; DNP3 restarts, stop/start application, file and config functions) | T0843 Program Download, T0816 Device Restart/Shutdown |
| D6 | Remote access software (TeamViewer, AnyDesk, ScreenConnect and others, from DNS/TLS names), RDP/VNC/SSH/Telnet from the internet, new remote sessions inside the network | T0822 External Remote Services, T0886 Remote Services |
| D7 | Network scans and device identification requests (Modbus 43/14, 17) | T0846 Remote System Discovery, T0888 Remote System Information Discovery |
| D8 | Control device reached from, or talking to, the internet | T0883 Internet Accessible Device |

Protocols decoded: Modbus/TCP (function, unit, addresses, values, device identification), DNP3 (link
and application function codes, with CRCs), DNS queries, TLS SNI. Other OT protocols (S7, EtherNet/IP,
IEC 104, BACnet, OPC UA...) are recognized by port.

## How it works

```
pcap/pcapng -> decode (Ethernet/IP/TCP/UDP) -> events (host, conn, listen, ot, dns, tls)
            -> inventory (who is who) -> baseline (what is normal) -> detections -> report
```

- `pcap.py` reads pcap/pcapng and decodes frames, standard library only.
- `modbus.py`, `dnp3.py`, `netproto.py` turn payloads into normalized events (`events.py`).
- `inventory.py` builds the asset list: MAC vendor, roles (PLC, HMI, RTU...), services, identity.
- `baseline.py` learns talkers, write paths, value ranges and write hours, and saves them as JSON.
- `detect.py` compares events with the baseline; `explain.py` writes the plain-language text.
- `lab.py` generates the synthetic plant and the attack scenarios used as the regression suite.

## The lab

The lab is a synthetic small plant: an HMI polling a Modbus PLC and a DNP3 RTU every minute,
operators adjusting setpoints during the day shift, an office PC on a separate subnet. Three days of
normal traffic form the baseline. Each scenario adds one attack inspired by a public incident. The
packets are well formed (tcpdump reports all checksums correct; DNP3 CRCs are valid).

Synthetic traffic proves the detections work as designed; it does not prove they work on every real
network. The decoders were also run against public captures from real equipment (the Digital Bond
Modbus and DNP3 test data in [automayt/ICS-pcap](https://github.com/automayt/ICS-pcap)) without
errors.

## Limitations (v0.1)

- Capture files only; no live capture yet.
- IPv4 only. Modbus/DNP3 messages split across TCP segments are skipped.
- DNP3 object headers are not decoded, so DNP3 writes have no point/value checks (D3).
- Remote access tools are recognized by DNS/TLS names; tools that connect by IP only are missed.
- Alerts are not stored between runs; each run reports what it saw.

## Roadmap

- v0.2: Zeek + [ICSNPP](https://github.com/cisagov/ICSNPP) input for the sensor and more protocols
  (EtherNet/IP, S7); DNP3 object decoding; firmware change detection.
- v0.3: live mode on the sensor appliance, local ring buffer, signed updates.
- Later: statistical models (polling periodicity, beaconing), shared priors across sites.

## Contributing

Issues and pull requests are welcome, especially captures from real small-utility networks
(anonymized) and new lab scenarios. Run `uv run pytest` before sending a change.

## Security

See [SECURITY.md](../SECURITY.md) to report a vulnerability.

## License

MIT. See [LICENSE](LICENSE).
