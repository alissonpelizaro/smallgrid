---
title: Top Cyber Actions for water systems
description: The eight actions EPA, CISA and the FBI ask every water system to take, and the part of SmallGrid that helps with each one.
---

In February 2024, EPA, CISA and the FBI published [*Top Cyber Actions for Securing Water Systems*](https://www.cisa.gov/resources-tools/resources/top-cyber-actions-securing-water-systems): eight actions every drinking water and wastewater system can take to reduce cyber risk, most of them free. The Community self-check is built on them, and the engine covers the parts that need eyes on the network.

| # | Action | Community | Engine |
| --- | --- | --- | --- |
| 1 | Reduce exposure to the public-facing internet | 3 questions · [exposure check](/docs/community/exposure/) · monthly re-check | [D6](/docs/engine/detections/#d6) remote access, [D8](/docs/engine/detections/#d8) internet traffic |
| 2 | Conduct regular cybersecurity assessments | 2 or 3 questions · yearly self-check · board report | Baseline and reports as evidence |
| 3 | Change default passwords immediately | 3 questions | [D2](/docs/engine/detections/#d2), [D3](/docs/engine/detections/#d3) catch what an attacker does with a password |
| 4 | Conduct an inventory of OT and IT assets | 3 questions | [`smallgrid inventory`](/docs/engine/cli/#smallgrid-inventory) |
| 5 | Develop and exercise incident response and recovery plans | 3 questions · plan · tabletop exercise | Every alert says what to do now and who to call |
| 6 | Back up OT and IT systems | 3 questions | [D5](/docs/engine/detections/#d5) program changes tell you when backups go stale |
| 7 | Reduce exposure to vulnerabilities | 3 questions · KEV check | [D7](/docs/engine/detections/#d7) scans and identification requests |
| 8 | Conduct cybersecurity awareness training | 2 questions · contact card on every page | Plain-language alerts staff can act on |

## 1. Reduce exposure to the public-facing internet

The single most important action. Attackers scan the whole internet for control systems they can reach; the 2023 attacks on Unitronics PLCs at water utilities used devices that were directly reachable with default passwords.

- **Community** asks whether the control system is kept off the internet, whether remote access uses a VPN with multi-factor authentication, and whether it is turned off when not needed. The [exposure check](/docs/community/exposure/) shows what the internet can actually see at the plant, and the monthly re-check says when that changes.
- **Engine** sees remote access software ([D6](/docs/engine/detections/#d6) `tool`), remote sessions from the internet (`inbound`), and control devices reached from or talking to the internet ([D8](/docs/engine/detections/#d8)).

## 2. Conduct regular cybersecurity assessments

- **Community** is a repeatable assessment: run it every year, keep the board report to show progress. It asks about CISA's free Cyber Hygiene vulnerability scanning and, for systems serving 3,301 people or more, the cybersecurity part of the Risk and Resilience Assessment required by America's Water Infrastructure Act.
- **Engine** keeps a [baseline](/docs/engine/usage/#1-learn-a-baseline) of what is normal and an [inventory](/docs/engine/cli/#smallgrid-inventory) that an assessor can review.

## 3. Change default passwords immediately

- **Community** asks about default passwords on every PLC, HMI, router, modem and remote tool; individual logins; and multi-factor authentication.
- **Engine** cannot see passwords, but it sees what an attacker does after logging in: commands from unexpected devices ([D2](/docs/engine/detections/#d2)) and values set outside safe limits ([D3](/docs/engine/detections/#d3)).

## 4. Conduct an inventory of OT and IT assets

- **Community** asks for lists of control equipment and office computers and a simple network drawing.
- **Engine** builds the control equipment list from traffic: every device with its address, maker (from the MAC address), role, protocols, peers and internet peers. [`smallgrid inventory`](/docs/engine/cli/#smallgrid-inventory) prints it or writes it to CSV. New devices raise [D1](/docs/engine/detections/#d1).

## 5. Develop and exercise incident response and recovery plans

- **Community** prints a [cyber incident response plan](/docs/community/self-check/#cyber-incident-response-plan) with the utility's own contacts and a [one-hour tabletop exercise](/docs/community/self-check/#tabletop-exercise) suited to the system, and asks whether the plant can run by hand.
- **Engine** alerts each come with what to do now, written for the operator on duty, and every HTML report ends with who to call.

## 6. Back up OT and IT systems

- **Community** asks about copies of PLC programs and HMI projects, offline backups of office systems, and restore tests.
- **Engine** flags program downloads, restarts and stops ([D5](/docs/engine/detections/#d5)): after a legitimate change, it is time to take a new backup; after an unexplained one, the backup is what you restore.

## 7. Reduce exposure to vulnerabilities

- **Community** asks about monthly updates, a patch plan with the integrator, and antivirus, and checks the plant's address against the CISA Known Exploited Vulnerabilities catalog.
- **Engine** sees the first steps of an attack on vulnerable devices: network scans and requests for make, model and firmware ([D7](/docs/engine/detections/#d7)).

## 8. Conduct cybersecurity awareness training

- **Community** asks about yearly training and whether staff know who to call, and prints CISA's 24/7 contact on every page.
- **Engine** writes alerts in plain language, so the operator on duty can act without a security background.

## Other federal resources

- [EPA Water Cybersecurity Assessment Tool and technical assistance](https://www.epa.gov/waterriskassessment/epa-cybersecurity-water-sector), free for water systems.
- [CISA Cyber Hygiene vulnerability scanning](https://www.cisa.gov/cyber-hygiene-services), free weekly scanning of internet-facing addresses.
- [Water and Wastewater Sector Incident Response Guide](https://www.cisa.gov/resources-tools/resources/water-and-wastewater-sector-incident-response-guide), CISA, FBI and EPA.
- [WaterISAC](https://www.waterisac.org/), the sector's information sharing center.
