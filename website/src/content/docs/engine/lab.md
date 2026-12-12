---
title: The lab
description: A synthetic small water plant with eight attack scenarios modeled on public incidents, used to show and to test every detection.
---

The lab generates the network traffic of a small water plant, adds one attack per scenario, runs the engine on each and checks that exactly the expected detections fire. It is the quickest way to see SmallGrid work, and it is the engine's regression test.

```bash
cd engine
uv run smallgrid lab
```

```text
SCENARIO                  INSPIRED BY                                   EXPECTED        FIRED           RESULT
normal                    -                                             -               -               PASS
s1_remote_setpoint        Oldsmar, FL (2021)                            D3 D6 D8        D3 D6 D8        PASS
s2_internet_plc_write     Unitronics PLCs at US water utilities (2023)  D2 D3 D8        D2 D3 D8        PASS
s3_remote_hmi_overflow    Muleshoe, TX (2024)                           D3 D4 D6 D8     D3 D4 D6 D8     PASS
s4_it_lateral             Arkansas City, KS (2024)                      D1 D7           D1 D7           PASS
s5_edge_discovery         Volt Typhoon advisories (2024)                D1 D7 D8        D1 D7 D8        PASS
s6_rogue_device_scan      Generic reconnaissance                        D1 D7           D1 D7           PASS
s7_program_restart        Generic maintenance abuse                     D1 D5           D1 D5           PASS
s8_offhours_write         Stolen credentials or insider                 D4              D4              PASS

9/9 scenarios match. Captures and HTML reports in lab-out/
```

You can also replay the scenarios on the [home page](/#replay), which shows the alerts each one raised.

## The plant

| Network | Address | Device |
| --- | --- | --- |
| Control (OT) `10.10.0.0/24` | `10.10.0.1` | Gateway (DNS, NTP) |
| | `10.10.0.10` | HMI, polls the PLC and the RTU every minute |
| | `10.10.0.20` | PLC, Modbus/TCP, chemical dosing and clearwell level |
| | `10.10.0.30` | RTU, DNP3, remote tank |
| Office (IT) `10.10.1.0/24` | `10.10.1.1` | Gateway |
| | `10.10.1.50` | Office computer |

Time zone `America/Chicago`. Three days of normal traffic, starting Monday, January 4, 2027, form the baseline. Operators adjust setpoints during the day shift (8 a.m. to 4 p.m.). The site configuration sets safe limits for two values: the chlorine dosing setpoint (100–300, in mg/L ×100) and the clearwell high-level setpoint (150–220 inches).

The packets are well formed: TCP and IP checksums are correct and DNP3 frames carry valid CRCs, so you can open every capture in Wireshark.

## The scenarios

| Scenario | What happens | Inspired by | Expected |
| --- | --- | --- | --- |
| `normal` | A normal morning, no attack | — | nothing |
| `s1_remote_setpoint` | Remote access software on the HMI; the chemical dosing setpoint is pushed far out of range | Oldsmar, FL (2021, as originally reported) | D3 D6 D8 |
| `s2_internet_plc_write` | A PLC reachable from the internet receives writes from an outside address | Unitronics PLC attacks on U.S. water utilities (2023) | D2 D3 D8 |
| `s3_remote_hmi_overflow` | VNC from the internet into the HMI at night; the tank high-level setpoint is raised | Muleshoe, TX (2024) | D3 D4 D6 D8 |
| `s4_it_lateral` | The office computer sweeps the network over SMB and reaches the HMI | Arkansas City, KS (2024) | D1 D7 |
| `s5_edge_discovery` | The network gateway asks the PLC for its identity; the PLC calls out to the internet | Volt Typhoon advisories (2024) | D1 D7 D8 |
| `s6_rogue_device_scan` | A new single-board computer scans for Modbus devices and reads the PLC identity | Generic reconnaissance | D1 D7 |
| `s7_program_restart` | An unknown laptop cold-restarts the RTU and restarts PLC communications | Generic maintenance abuse | D1 D5 |
| `s8_offhours_write` | The HMI writes a normal value at 3 a.m. | Stolen credentials or insider | D4 |

The scenarios are simplified models of what was publicly reported, not reconstructions of the actual incidents.

## What it produces

`lab-out/` (or the folder you pass) contains:

- `site.toml`: the site configuration with the two safe limits.
- `baseline.pcap` and `baseline.json`: the three normal days and the learned baseline.
- One `.pcap` and one `.html` report per scenario.

Run the engine on them yourself:

```bash
uv run smallgrid analyze lab-out/s3_remote_hmi_overflow.pcap \
  --baseline lab-out/baseline.json --config lab-out/site.toml --html s3.html
```

## Reproducibility

The same `--seed` always produces byte-for-byte the same traffic, so the scorecard is a reliable test. The engine's test suite runs it, and continuous integration runs `smallgrid lab` on every change.

## What the lab proves, and what it does not

The lab shows that each detection fires on the pattern it was designed for, and that a normal day stays quiet. It does not prove the engine works on every real network: real plants have more devices, vendors and habits. The decoders have also been run against public captures from real Modbus and DNP3 equipment without errors. Anonymized captures from real small utilities are the most useful [contribution](/docs/project/contributing/) you can make.
