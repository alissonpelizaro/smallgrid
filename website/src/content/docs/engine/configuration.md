---
title: Site configuration
description: The optional site.toml file — time zone, internal networks, scan sensitivity and safe limits for critical process values.
---

The engine works without any configuration. A small TOML file makes it fit your site: the local time zone for the unusual-hour check, your internal address ranges, and the safe limits of your most critical values.

Pass it to any command with `--config site.toml`.

## Example

```toml
# site.toml
timezone = "America/Chicago"
internal_networks = ["10.10.0.0/16", "192.168.1.0/24"]
scan_threshold = 10
scan_window = 60

[[tags]]
name = "Chlorine dosing setpoint (mg/L x100)"
host = "10.10.0.20"
unit = 1
address = 10
min = 100
max = 300

[[tags]]
name = "Clearwell high-level setpoint (inches)"
host = "10.10.0.20"
unit = 1
address = 12
min = 150
max = 220
```

Every key is optional. An unknown key stops the command with an error, so a typo does not go unnoticed.

## Keys

<a id="cfg-timezone"></a>

### timezone

| Type | Default |
| --- | --- |
| IANA time zone name | `"UTC"` |

The plant's local time zone, such as `"America/New_York"`, `"America/Chicago"`, `"America/Denver"`, `"America/Los_Angeles"`. Used to decide whether a command came at an unusual hour (D4) and to print times in reports. Set it: with the default, "3 a.m." means 3 a.m. UTC.

<a id="cfg-internal_networks"></a>

### internal_networks

| Type | Default |
| --- | --- |
| list of CIDR ranges | `["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8"]` |

Addresses inside these ranges are your network; anything else (except multicast and broadcast) is the internet. This decides what counts as a new internal device (D1), as internet exposure (D8) and as remote access from outside (D6).

If your plant uses public addresses internally, add them here. If you list your own ranges, the defaults are replaced, so include every private range you use.

<a id="cfg-scan_threshold"></a>

### scan_threshold

| Type | Default |
| --- | --- |
| integer | `10` |

<a id="cfg-scan_window"></a>

### scan_window

| Type | Default |
| --- | --- |
| seconds | `60` |

A device that contacts at least `scan_threshold` different internal hosts within `scan_window` seconds raises a scan alert (D7). Raise the threshold if a backup or monitoring server legitimately touches many hosts at once.

<a id="cfg-tags"></a>

## Safe limits: [[tags]]

A tag names one process value and gives it hard limits. A write outside them is a **critical** alert (D3), even if nobody ever wrote that register before. Use tags for values where a wrong number is dangerous: chemical dosing setpoints, tank high and low levels, pump speeds, pressure setpoints.

| Field | Required | Meaning |
| --- | --- | --- |
| `host` | yes | IP address of the controller (PLC or RTU) that holds the value |
| `address` | yes | Protocol register or coil address, starting at 0 (see below) |
| `unit` | no | Modbus unit id. Leave it out to match any unit. |
| `name` | no | A name operators recognize. It appears in the alert. |
| `min` | no | Lowest safe value, in the raw units written on the wire |
| `max` | no | Highest safe value, in the raw units written on the wire |

You can set only `min` or only `max`.

### Register numbers and addresses

PLC documentation often uses Modicon numbering, where holding registers start at 40001. The engine uses the address that travels in the Modbus message, which starts at 0:

| Documentation says | Use `address =` |
| --- | --- |
| Holding register 40001 | `0` |
| Holding register 40011 | `10` |
| Holding register 400101 (six-digit style) | `100` |
| Coil 00001 | `0` |

When in doubt, ask your integrator for the protocol address, or look at the `address` in a D3 alert from your own traffic.

### Raw values and scaling

Modbus registers carry whole numbers. PLC programs often scale them: `150` may mean 1.50 mg/L, or 15.0 feet. Write `min` and `max` in the same raw units the HMI writes, and put the scaling in the name so operators read the alert correctly, as in `"Chlorine dosing setpoint (mg/L x100)"`. For coils, values are `0` (off) and `1` (on).

### What tags apply to

Tags apply to Modbus writes whose values the engine decodes: write single coil (5), write single register (6), write multiple coils (15), write multiple registers (16) and read/write multiple registers (23). DNP3 writes are checked for who sent them and when, not for their values, because v0.1 does not decode DNP3 objects.
