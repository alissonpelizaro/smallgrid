---
title: Python API
description: Use the engine as a library — learn, analyze, read alerts and explanations, iterate raw events.
---

Everything the command line does is available from Python. The package is `smallgrid`; it needs Python 3.11 or newer and nothing else.

> [!WARNING]
> SmallGrid is at v0.1. The functions below are stable enough to script against, but names may change before 1.0. Pin the version you use.

## Learn and analyze

```python
from smallgrid import analysis, report
from smallgrid.baseline import Baseline
from smallgrid.config import load

config = load("site.toml")          # or load(None) for defaults

# Learn a baseline and save it
learned = analysis.learn(["week1-mon.pcap", "week1-tue.pcap"], config)
learned.baseline.save("baseline.json")

# Analyze new traffic against it
baseline = Baseline.load("baseline.json")
result = analysis.analyze(["today.pcap"], config, baseline=baseline)

for alert in result.alerts:          # sorted by severity, then time
    print(alert.severity, alert.detection, alert.title, alert.src, alert.dst, alert.count)
```

`analysis.analyze` takes either `baseline=` or `learn_hours=` (learn from the first hours of the capture), never both.

## Results

`analysis.learn` and `analysis.analyze` return a `Result`:

| Attribute | Type | Content |
| --- | --- | --- |
| `capture` | `Capture` | `paths`, `frames`, `decoded`, `first_ts`, `last_ts` |
| `inventory` | `Inventory` | `active_assets()` returns the devices seen |
| `baseline` | `Baseline` | The baseline used or learned; `hours_learned` |
| `alerts` | `list[Alert]` | Empty for `learn` |
| `notes` | `list[str]` | Anything that limited the analysis |

## Alerts and explanations

```python
from smallgrid.explain import explain

alert = result.alerts[0]
alert.detection, alert.variant       # "D3", "limit"
alert.severity                       # "critical" | "high" | "medium"
alert.technique                      # ("T0836", "Modify Parameter") or None
alert.facts                          # structured details: values, addresses, ports...
alert.ts, alert.last_ts              # first and last seen, Unix time

text = explain(alert)
text.what, text.why, text.steps      # the plain-language explanation
```

## Reports

```python
report.write_html(result, "report.html")
report.write_json(result, "report.json")
report.write_inventory_csv(result, "assets.csv")
data = report.to_dict(result)        # the JSON report as a dict
print(report.text_summary(result))
```

## Configuration in code

```python
from smallgrid.config import Config, Tag

config = Config(
    timezone="America/Chicago",
    tags=[Tag(host="10.10.0.20", unit=1, address=10, name="Chlorine setpoint", min=100, max=300)],
)
```

## Raw events

To build your own checks, iterate the normalized events directly:

```python
from smallgrid.events import Capture

for ev in Capture(["today.pcap"]):
    if ev.kind == "ot" and ev.op == "write":
        print(ev.ts, ev.src, "->", ev.dst, ev.protocol, ev.function, ev.address, ev.values)
```

| Field | Meaning |
| --- | --- |
| `ts` | Unix time |
| `kind` | `host`, `conn`, `listen`, `ot`, `dns` or `tls` |
| `src`, `dst`, `sport`, `dport`, `transport` | Addresses and ports |
| `mac` | Source MAC (`host` events) |
| `service` | Service guessed from the server port (`conn`) |
| `protocol` | `modbus` or `dnp3` (`ot`) |
| `op` | `read`, `write`, `program`, `restart`, `stop`, `identify`, `diagnostic`, `response`, `exception` or `other` |
| `function` | Protocol function name, such as `WRITE_SINGLE_REGISTER` or `COLD_RESTART` |
| `is_request` | `True` for requests, `False` for responses |
| `unit` | Modbus unit id, or DNP3 destination address |
| `address`, `values` | First register or coil (0-based) and the values written |
| `name` | DNS query name or TLS server name |

## Lab

```python
from smallgrid import lab

scores = lab.run("lab-out", seed=7)
assert all(s.passed for s in scores)
```
