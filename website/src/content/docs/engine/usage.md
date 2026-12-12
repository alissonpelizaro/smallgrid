---
title: Usage guide
description: The day-to-day workflow with the engine, from learning a baseline to reading alerts, running it every day and tuning it.
---

This sheet walks through using the engine on your own network. You need capture files ([how to record them](/docs/engine/capture/)) and the engine installed ([get started](/docs/getting-started/)).

The commands below assume you are in the `engine` folder and run them with `uv run`. If you installed with pip into an active virtual environment, drop the `uv run`.

## 1. Learn a baseline

Pick a period of normal operation, ideally a full week, with no maintenance work. Learn from it:

```bash
uv run smallgrid learn captures/week1/*.pcap -o baseline.json --config site.toml
```

```text
Learned 168.0 h from 2210744 frames: 9 assets, 31 connections, 4 write paths -> baseline.json
```

- Files must be given in time order (date-and-time names sort correctly).
- With less than 24 hours, the engine prints a tip: the unusual-hour detection (D4) needs at least a day.
- `--config` is optional; see [site configuration](/docs/engine/configuration/).

The baseline is a readable JSON file. Look through it: if you see a device or a connection that should not be there, you found something before writing a single alert. See [baseline file](/docs/engine/reports/#baseline-file).

## 2. Check the inventory

```bash
uv run smallgrid inventory captures/week1/*.pcap --csv assets.csv
```

```text
IP              ZONE  MAKER (MAC)                         IDENTITY                            ROLE
10.10.0.10      OT    Dell                                -                                   HMI/SCADA (Modbus client)
10.10.0.20      OT    Rockwell Automation                 -                                   PLC/RTU (Modbus server)
```

Walk through the list with your operators. Every device should have a known owner and purpose. An inventory of OT and IT assets is one of the EPA/CISA/FBI [Top Cyber Actions](/docs/reference/top-cyber-actions/), and this is a quick way to start one.

## 3. Set safe limits for critical values

The baseline learns the range of values operators normally write. For values where a mistake is dangerous, such as chemical dosing setpoints, tank levels or pump speeds, also tell the engine the hard limits. A write outside them is a critical alert, even the first time.

```toml
timezone = "America/Chicago"

[[tags]]
name = "Chlorine dosing setpoint (mg/L x100)"
host = "10.10.0.20"
unit = 1
address = 10
min = 100
max = 300
```

Ask your integrator for the register map of each PLC. See [site configuration](/docs/engine/configuration/) for the details, including how register numbers map to addresses.

## 4. Analyze new traffic

```bash
uv run smallgrid analyze captures/today/*.pcap --baseline baseline.json --config site.toml --html report.html
```

```text
Capture: 260 frames, 2027-01-07 13:00:00 CST -> 2027-01-07 13:59:01 CST
Baseline: 72.0 h learned, 6 known assets
Assets seen: 4
Alerts: 1 critical, 2 high
  [CRITICAL] D3 Process value set outside its safe limits: 10.10.0.10 -> 10.10.0.20
             10.10.0.10 set register 10 (Chlorine dosing setpoint (mg/L x100)) on 10.10.0.20 (unit 1) to 11100. Your safe range for this value is 100 to 300.
  [HIGH    ] D6 Remote access software in use: 10.10.0.10 (x2)
             10.10.0.10, a control system computer, contacted TeamViewer remote access servers (router15.teamviewer.com).
  [HIGH    ] D8 Control device talking to the internet: 10.10.0.10 -> 203.0.113.80
             Control device 10.10.0.10 connected to 203.0.113.80 on the internet (port 443).
HTML report: report.html
```

Open `report.html` in any browser. It is a single file with no external resources, so you can also email it or print it.

### Without a saved baseline

For a one-off look at a single long capture, let the engine learn from its first hours and check the rest:

```bash
uv run smallgrid analyze long-capture.pcapng --learn-hours 48
```

If the capture ends inside the learning window, no detection runs and the report says so.

## 5. Act on an alert

Every alert has three parts:

- **What happened**, with the devices and values involved.
- **Why it matters** for a water system.
- **What to do now**: numbered steps, starting with the safest checks.

Severities mean:

| Severity | Meaning | Examples |
| --- | --- | --- |
| Critical | Act now. Possible effect on the process or safety. | Setpoint outside safe limits; control device reached from the internet; unknown device restarts or stops a controller |
| High | Investigate today. | Command from a device that never sent one; remote access software on a control computer; program download |
| Medium | Review soon. Often explained by maintenance. | New device; new connection to a controller; command at an unusual hour; scan of a few hosts |

If you think you are under attack, the report lists who to call. CISA takes reports 24/7 at report@cisa.gov or 1-888-282-0870.

## Run it every day

Scheduling turns the engine into a daily watch. On a Linux capture computer that writes hourly files with tcpdump (see [capture](/docs/engine/capture/#record-the-traffic)), this script analyzes yesterday's files and emails you when something high or critical shows up:

```bash
#!/bin/sh
# /usr/local/bin/smallgrid-daily
set -u
cd /opt/smallgrid/engine
day=$(date -d yesterday +%Y%m%d)
out=/var/lib/smallgrid/report-$day.html
if ! uv run smallgrid analyze /var/lib/captures/plant-$day-*.pcap \
       --baseline /etc/smallgrid/baseline.json --config /etc/smallgrid/site.toml --html "$out"; then
  echo "SmallGrid found high or critical alerts. Report: $out" | mail -s "SmallGrid alert $day" operator@example.org
fi
```

```text
# crontab: every day at 06:15
15 6 * * * /usr/local/bin/smallgrid-daily
```

`analyze` exits with code `1` when there is at least one high or critical alert, `0` otherwise, so any scheduler can react to it. See [exit codes](/docs/engine/cli/#exit-codes).

## Keep the baseline current

The baseline describes your plant as it was. When the plant changes on purpose (a new PLC, a new HMI, a reprogrammed controller, a new vendor connection), the engine will flag the change, which is what you want the first time. After you confirm it, **learn a new baseline** from a normal period that includes the change.

Good habits:

- Re-learn after planned work, not during it.
- Keep old baselines (`baseline-2027-01.json`) so you can compare.
- Review the baseline file after each re-learn, as in step 1.

## Tune false alarms

| You see | Likely cause | What to do |
| --- | --- | --- |
| D1, D2 or D5 during a maintenance visit | The integrator's laptop | Expected. Confirm with the integrator, then re-learn after the work if the change is permanent. |
| D7 scan from a backup or monitoring server | It contacts many hosts by design | Raise `scan_threshold` in the [site configuration](/docs/engine/configuration/), or learn a baseline that includes it. |
| D4 on a legitimate night shift | The baseline period had no night commands | Learn from a period that includes night operations. |
| D3 range alerts on a value that moves a lot | The learned range is narrow | Set explicit `min` and `max` for that value as a tag. |
