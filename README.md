# SmallGrid

**Open-source cybersecurity for small water and wastewater utilities.**

[![CI](https://github.com/alissonpelizaro/smallgrid/actions/workflows/ci.yml/badge.svg)](https://github.com/alissonpelizaro/smallgrid/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](engine/pyproject.toml)
[![MITRE ATT&CK for ICS](https://img.shields.io/badge/MITRE%20ATT%26CK-ICS-red)](https://attack.mitre.org/matrices/ics/)
[![Docs](https://img.shields.io/badge/docs-website-0b5cad)](https://alissonpelizaro.github.io/smallgrid/)

**Website and full documentation: [alissonpelizaro.github.io/smallgrid](https://alissonpelizaro.github.io/smallgrid/)**

Most of the roughly 50,000 community water systems in the United States serve small towns. They run
SCADA, PLCs and remote access like any large utility, but they have no security team, and the
attacks against them are real: remote access abused to change chemical dosing, internet-exposed
PLCs taken over through default passwords, ransomware forcing plants into manual operation.

SmallGrid does the work of a security operations center for an operator who also maintains the
pumps: it shows what you have, warns you when something changes on the control network, and tells
you what to do next, in plain language.

## What is in this repository

| Component | What it does | Status |
| --- | --- | --- |
| [**engine/**](engine/) | Passive OT/ICS network monitoring. Reads network captures, decodes Modbus/TCP and DNP3, builds an asset inventory, learns normal behavior and raises alerts mapped to MITRE ATT&CK for ICS. Never sends a packet to your equipment. | v0.1, capture files |
| [**community/**](community/) | Free web self-check that needs no hardware: a guided assessment based on the EPA/CISA/FBI *Top Cyber Actions for Securing Water Systems*, a passive internet exposure check, and printable incident response plan, tabletop exercise and board report. | v0.1 |
| [**website/**](website/) | The [project website and documentation](https://alissonpelizaro.github.io/smallgrid/), built with Astro and Pagefind and deployed to GitHub Pages. | live |

## Try it in two minutes

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
# Engine: generate a synthetic water plant, replay 8 attack scenarios and score the detections
cd engine && uv sync && uv run smallgrid lab

# Community: run the self-check web app with demo exposure data
cd community && uv sync && SMALLGRID_EXPOSURE_PROVIDER=demo uv run smallgrid-community serve
# then open http://127.0.0.1:8000
```

## Engine detections

| ID | Detection | MITRE ATT&CK for ICS |
| --- | --- | --- |
| D1 | New device, or new connection to control equipment | - |
| D2 | Write command from a device that never wrote to that controller | T0855 |
| D3 | Setpoint outside the operator's safe limits or the learned range | T0836 |
| D4 | Write at an hour when writes never happen | T0855 |
| D5 | PLC/RTU program download, restart or stop | T0843, T0816 |
| D6 | Remote access software or remote sessions from the internet | T0822, T0886 |
| D7 | Network scans and device identification requests | T0846, T0888 |
| D8 | Control device reached from, or talking to, the internet | T0883 |

Each alert explains what happened, why it matters and what to do now. The synthetic lab reproduces
attacks inspired by public incidents (Oldsmar 2021, the 2023 Unitronics PLC attacks, Muleshoe 2024,
Arkansas City 2024, Volt Typhoon) and checks that each one fires exactly the expected detections,
and that a normal day fires none.

## Design principles

- **Passive by design.** Nothing in SmallGrid writes to an industrial network or scans a utility's address.
- **Plain language.** Every alert and recommendation is written for operators, not security analysts.
- **Small footprint.** The engine has no third-party runtime dependencies.
- **Free for the smallest systems.** The self-check needs no hardware and no account.

## Roadmap

- Engine: Zeek + [ICSNPP](https://github.com/cisagov/ICSNPP) input, EtherNet/IP and S7, DNP3 object decoding, live mode on a low-cost sensor.
- Cloud: alert explanations from a language model, grounded in CISA advisories and playbooks; multi-site console for state associations and managed service providers.
- Rural hospitals and community banks, after water.

## Contributing

Issues and pull requests are welcome, especially anonymized captures from real small-utility
networks, new lab scenarios and feedback from operators. Run the tests in each component with
`uv run pytest`.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
