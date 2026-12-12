---
title: Roadmap
description: What SmallGrid does in v0.1, what comes next for the engine and Community, and where the project goes after water.
---

SmallGrid is early software. This page says what exists today and what is planned. Plans change with what operators and contributors find in the field; they are not promises or dates.

## Today: v0.1

**Engine**

- Reads pcap and pcapng captures; decodes Modbus/TCP and DNP3; sees DNS and TLS server names.
- Learns a baseline; runs eight detections (D1–D8) mapped to MITRE ATT&CK for ICS.
- Plain-language alerts with what to do now; HTML, JSON and terminal reports; device inventory.
- A lab of eight attack scenarios inspired by public incidents, plus a normal day, all passing in CI.
- No third-party runtime dependencies.

**Community**

- Self-check on the eight *Top Cyber Actions*, with statuses and priorities.
- Passive internet exposure check with KEV cross-check, and the monthly re-check by email.
- Printable incident response plan, tabletop exercise and board report.

**Known limits.** Capture files only, IPv4 only, Modbus and DNP3 messages split across TCP segments are skipped, DNP3 objects are not decoded, alerts are not stored between runs, and there is no public hosted copy of Community. See [engine limitations](/docs/engine/overview/#limitations-of-v01).

## Next for the engine

| Step | Planned |
| --- | --- |
| v0.2 | Input from [Zeek](https://zeek.org/) with CISA's [ICSNPP](https://github.com/cisagov/ICSNPP) parsers, for more protocols (EtherNet/IP, S7) on a sensor. DNP3 object decoding, so DNP3 writes get value checks. Firmware change detection. |
| v0.3 | Live mode on a low-cost sensor appliance, with a local ring buffer of recent traffic and signed updates. |
| Later | Statistical models for polling periodicity and beaconing. Shared priors across sites, so a new site starts with what is normal for plants like it. |

## Next for Community and the cloud

- Plain-language alert explanations from a language model, **grounded in CISA advisories and playbooks**, as an optional service. The engine keeps working offline without it.
- A multi-site console for state associations, circuit riders and managed service providers who look after many small utilities.
- A hosted public instance, once there is a partner to run it responsibly.

## After water

The same problem exists wherever small organizations run critical systems without security staff. Next in line: **rural hospitals** and **community banks**, reusing the same approach: passive, plain language, free for the smallest.

## Shape the roadmap

The most useful input comes from the field:

- **Operators and managers**: what was confusing, what was missing, what you would need to use it.
- **Integrators**: which PLCs, protocols and remote access tools you see at small plants.
- **Anyone with anonymized captures** from real small-utility networks, shared with permission.

Open an [issue](https://github.com/alissonpelizaro/smallgrid/issues) or see [Contributing](/docs/project/contributing/).
