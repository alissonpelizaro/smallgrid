---
title: Reports and file formats
description: The terminal summary, the HTML operator report, the JSON report, the inventory CSV and the baseline file.
---

## Terminal summary

`smallgrid analyze` always prints a summary:

```text
Capture: 260 frames, 2027-01-07 13:00:00 CST -> 2027-01-07 13:59:01 CST
Baseline: 72.0 h learned, 6 known assets
Assets seen: 4
Alerts: 1 critical, 2 high
  [CRITICAL] D3 Process value set outside its safe limits: 10.10.0.10 -> 10.10.0.20
             10.10.0.10 set register 10 (Chlorine dosing setpoint (mg/L x100)) on 10.10.0.20 (unit 1) to 11100. Your safe range for this value is 100 to 300.
```

Alerts are sorted by severity, then by time. `(x2)` after an alert means it happened twice. Notes at the end explain anything that limited the analysis, such as a baseline too short for D4.

## HTML report

`--html report.html` writes the report for the operator: one file, no external resources, readable offline, printable.

It contains:

1. A header with the capture period, packet count, baseline length and alert counts by severity.
2. One card per alert: severity, title, what happened, why it matters, what to do now, detection id, time, repeat count and a link to the MITRE ATT&CK technique.
3. **If you think you are under attack**: CISA (24/7, report@cisa.gov, 1-888-282-0870), the FBI, WaterISAC and your state drinking water program.
4. The device list: IP, MAC, maker, zone, role, services, identity, peers and internet peers.

See real ones produced by the lab: [S1 Oldsmar-style](/examples/lab/s1_remote_setpoint.html), [S3 Muleshoe-style](/examples/lab/s3_remote_hmi_overflow.html), [S7 program restart](/examples/lab/s7_program_restart.html), [a normal day](/examples/lab/normal.html).

## JSON report

`--json report.json` writes everything, for scripts, dashboards or a SIEM.

```json
{
  "smallgrid": "0.1.0",
  "capture": {
    "files": ["s1_remote_setpoint.pcap"],
    "frames": 260,
    "decoded": 260,
    "start": "2027-01-07 13:00:00 CST",
    "end": "2027-01-07 13:59:01 CST"
  },
  "baseline_hours": 72.0,
  "summary": { "critical": 1, "high": 2 },
  "alerts": [
    {
      "detection": "D3",
      "variant": "limit",
      "severity": "critical",
      "title": "Process value set outside its safe limits",
      "src": "10.10.0.10",
      "dst": "10.10.0.20",
      "first_seen": "2027-01-07 13:30:01 CST",
      "last_seen": "2027-01-07 13:30:01 CST",
      "count": 1,
      "technique": { "id": "T0836", "name": "Modify Parameter" },
      "what": "10.10.0.10 set register 10 (Chlorine dosing setpoint (mg/L x100)) on 10.10.0.20 (unit 1) to 11100. ...",
      "why": "If this value controls chemical dosing, tank levels or pumps, ...",
      "steps": ["Look at the HMI and confirm the current value. ...", "..."],
      "facts": { "value": 11100, "address": 10, "unit": 1, "function": "WRITE_SINGLE_REGISTER", "tag": "...", "min": 100, "max": 300 }
    }
  ],
  "inventory": [ { "ip": "10.10.0.20", "zone": "OT", "roles": ["PLC/RTU (Modbus server)"], "...": "..." } ],
  "notes": []
}
```

| Field | Meaning |
| --- | --- |
| `capture` | Files read, frames read and decoded, first and last packet time |
| `baseline_hours` | Length of the baseline used |
| `summary` | Number of alerts per severity |
| `alerts[]` | One object per alert, sorted by severity then time |
| `alerts[].detection`, `variant` | Detection id (`D1`…`D8`) and variant (see [detections](/docs/engine/detections/)) |
| `alerts[].technique` | MITRE ATT&CK for ICS technique, or `null` |
| `alerts[].what`, `why`, `steps` | The plain-language explanation |
| `alerts[].facts` | The structured data behind the text; keys depend on the detection |
| `inventory[]` | Devices active in the capture, same fields as the CSV below |
| `notes[]` | Anything that limited the analysis |

Times are in the site [time zone](/docs/engine/configuration/#cfg-timezone).

## Inventory CSV

`smallgrid inventory … --csv assets.csv` writes one row per device:

| Column | Meaning |
| --- | --- |
| `ip` | IPv4 address |
| `mac` | MAC address, when the capture shows it |
| `vendor` | Maker, from the MAC address |
| `zone` | `OT` for devices with industrial roles or protocols, `IT` otherwise |
| `roles` | For example `PLC/RTU (Modbus server)`, `HMI/SCADA (Modbus client)`, `RTU (DNP3 outstation)`, `SCADA master (DNP3)` |
| `protocols` | Industrial protocols seen |
| `serves` | Services it answers, as `name/port/transport` |
| `device` | Identity reported by the device (vendor, product code, revision), `key=value` pairs |
| `peers` | Number of internal devices it talks to |
| `external_peers` | Number of internet addresses it talks to |

## Baseline file

`smallgrid learn` writes a JSON baseline you can read and keep under version control.

| Field | Content | Example entry |
| --- | --- | --- |
| `format` | File format version | `1` |
| `start`, `end` | Learning period, Unix time | |
| `events` | Number of events learned from | |
| `assets` | Devices and their roles | `"10.10.0.20": ["modbus-server"]` |
| `pairs` | Client/server connections | `"10.10.0.10>10.10.0.20:502/tcp"` |
| `writers` | Who writes to which controller, per protocol | `"10.10.0.10>10.10.0.20/modbus"` |
| `write_ranges` | Learned range per register: `[min, max, count]` | `"10.10.0.20\|1\|10": [150, 220, 412]` |
| `write_hours` | Local hours with writes, per pair | `"10.10.0.10>10.10.0.20": [8, 10, 12, 14, 16]` |
| `commands` | Program, restart and stop commands seen | `"10.10.0.40>10.10.0.30/dnp3/COLD_RESTART"` |
| `identifiers` | Devices that asked others to identify themselves | `"10.10.0.1"` |
| `external` | Internal devices and the internet addresses they talk to | `"10.10.1.50<>203.0.113.7"` |
| `remote_access` | Devices and the remote access tools they use | `"10.10.1.50\|TeamViewer"` |

Reviewing it is worthwhile: a vendor laptop in `writers` or a controller in `external` is a finding on its own.
