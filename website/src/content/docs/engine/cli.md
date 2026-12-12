---
title: Command reference
description: Every smallgrid command and option, with outputs and exit codes.
---

```text
smallgrid [--version] {learn,analyze,inventory,lab} ...
```

All commands read capture files (pcap or pcapng) and never send anything on a network. Pass several capture files in time order.

## smallgrid learn

Learn normal behavior from captures and save a baseline.

```text
smallgrid learn CAPTURE [CAPTURE ...] [-o OUTPUT] [--config CONFIG]
```

| Option | Default | Description |
| --- | --- | --- |
| `CAPTURE` | (required) | One or more pcap or pcapng files, in time order |
| `-o`, `--output` | `baseline.json` | Where to write the baseline |
| `--config` | none | [Site configuration](/docs/engine/configuration/) (TOML) |

Prints one summary line: hours learned, frames read, assets, connections and write paths. If the period is shorter than 24 hours, it also prints a tip, because the unusual-hour detection needs a full day.

## smallgrid analyze

Find unusual activity in captures.

```text
smallgrid analyze CAPTURE [CAPTURE ...] (--baseline FILE | --learn-hours N)
                  [--config CONFIG] [--html FILE] [--json FILE]
```

| Option | Description |
| --- | --- |
| `CAPTURE` | One or more pcap or pcapng files, in time order |
| `--baseline FILE` | Baseline from `smallgrid learn` |
| `--learn-hours N` | Instead of a baseline, learn from the first N hours of the capture and check the rest |
| `--config CONFIG` | [Site configuration](/docs/engine/configuration/) (TOML) |
| `--html FILE` | Write the operator report as a self-contained HTML page |
| `--json FILE` | Write the full result as JSON ([format](/docs/engine/reports/#json-report)) |

Give exactly one of `--baseline` or `--learn-hours`. The terminal output lists the capture period, the baseline size, the number of assets, a count of alerts by severity, and one line per alert with its explanation.

## smallgrid inventory

List the devices seen in captures.

```text
smallgrid inventory CAPTURE [CAPTURE ...] [--config CONFIG] [--csv FILE]
```

| Option | Description |
| --- | --- |
| `CAPTURE` | One or more pcap or pcapng files |
| `--config CONFIG` | Site configuration, used for the internal networks |
| `--csv FILE` | Also write the inventory as CSV ([columns](/docs/engine/reports/#inventory-csv)) |

Prints a table with IP, zone (OT or IT), maker from the MAC address, device identity (when a device reports vendor, product code and revision) and roles.

## smallgrid lab

Generate the synthetic lab, run every scenario and print a scorecard.

```text
smallgrid lab [OUTDIR] [--seed SEED]
```

| Option | Default | Description |
| --- | --- | --- |
| `OUTDIR` | `lab-out` | Folder for the generated captures, baseline, site configuration and HTML reports |
| `--seed` | `7` | Random seed. The same seed always produces the same traffic. |

See [the lab](/docs/engine/lab/).

## Exit codes

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `learn` | Baseline written | — | Invalid arguments |
| `analyze` | No high or critical alert | At least one high or critical alert | Invalid arguments, or neither or both of `--baseline` and `--learn-hours` |
| `inventory` | Done | — | Invalid arguments |
| `lab` | Every scenario matched | At least one scenario did not match | Invalid arguments |

A file that cannot be read stops the command with an error message and a non-zero exit code.
