---
title: Glossary
description: Plain-language definitions of the water, control system and security terms used in SmallGrid and its documentation.
---

## A–C

<dl>
<dt id="awia">AWIA</dt>
<dd>America's Water Infrastructure Act of 2018. Section 2013 requires community water systems serving more than 3,300 people to assess their risks, cyber included, and keep an emergency response plan. Smaller systems are not covered, which is most of them.</dd>

<dt id="baseline">Baseline</dt>
<dd>What the engine learned as normal for your network from a capture of ordinary days: devices, who talks to whom, who writes to which register, value ranges, hours of activity. Stored in <code>baseline.json</code>. See <a href="/docs/engine/usage/#1-learn-a-baseline">Learn a baseline</a>.</dd>

<dt id="capture">Capture</dt>
<dd>A file of recorded network traffic (pcap or pcapng), made with tcpdump, dumpcap or Wireshark from a mirror port or TAP. See <a href="/docs/engine/capture/">Capture</a>.</dd>

<dt id="cisa">CISA</dt>
<dd>The Cybersecurity and Infrastructure Security Agency, the US federal agency for critical infrastructure security. Reports: report@cisa.gov or 1-888-282-0870, 24/7.</dd>

<dt id="coil">Coil</dt>
<dd>A single on/off value in a Modbus device, such as a pump start. Recorded as 0 or 1.</dd>

<dt id="cws">Community water system</dt>
<dd>A public water system that serves the same people year-round. There are about 51,000 in the US; more than 92% serve 10,000 people or fewer.</dd>
</dl>

## D–H

<dl>
<dt id="detection">Detection (D1–D8)</dt>
<dd>One of the eight checks the engine runs on each capture. See <a href="/docs/engine/detections/">Detections</a>.</dd>

<dt id="dnp3">DNP3</dt>
<dd>Distributed Network Protocol, common between SCADA masters and RTUs in water and power. Port 20000.</dd>

<dt id="exposure">Exposure</dt>
<dd>What anyone on the internet can reach at an address. See <a href="/docs/community/exposure/">Internet exposure check</a>.</dd>

<dt id="hmi">HMI</dt>
<dd>Human-machine interface: the screen operators use to watch and control the process, usually a PC running SCADA software or a touch panel.</dd>
</dl>

## I–M

<dl>
<dt id="ics">ICS</dt>
<dd>Industrial control system: the PLCs, RTUs, HMIs and networks that run a physical process.</dd>

<dt id="internal-networks">Internal networks</dt>
<dd>The address ranges the engine treats as yours. Everything else is the internet. See <a href="/docs/engine/configuration/#cfg-internal_networks"><code>internal_networks</code></a>.</dd>

<dt id="inventory">Inventory</dt>
<dd>The list of devices seen on the network, with maker, role, protocols and peers. See <a href="/docs/engine/cli/#smallgrid-inventory"><code>smallgrid inventory</code></a>.</dd>

<dt id="it-ot">IT and OT</dt>
<dd>Information technology (office computers, email, billing) and operational technology (the control system). The engine puts each device in one zone: OT if it has an industrial role or protocol, IT otherwise.</dd>

<dt id="kev">KEV</dt>
<dd>CISA's Known Exploited Vulnerabilities catalog: weaknesses with evidence of real attacks. A KEV entry on an internet-facing device means fix it now.</dd>

<dt id="mfa">MFA</dt>
<dd>Multi-factor authentication: a second proof besides the password, such as a code from a phone app. Stops most account takeovers.</dd>

<dt id="mirror-port">Mirror port (SPAN)</dt>
<dd>A switch port set to receive a copy of other ports' traffic. The usual way to feed the engine. See <a href="/docs/engine/capture/#option-a-mirror-port-span">Option A</a>.</dd>

<dt id="mitre-attack">MITRE ATT&amp;CK for ICS</dt>
<dd>A public catalog of attacker techniques against industrial systems. See <a href="/docs/reference/attack-mapping/">mapping</a>.</dd>

<dt id="modbus">Modbus/TCP</dt>
<dd>The most common industrial protocol, with no authentication at all. A client (HMI) reads and writes coils and registers on a server (PLC). Port 502.</dd>
</dl>

## O–R

<dl>
<dt id="outstation">Outstation</dt>
<dd>The DNP3 name for a field device that answers a SCADA master, usually an RTU.</dd>

<dt id="passive">Passive monitoring</dt>
<dd>Watching a copy of the traffic without ever sending anything. The engine is receive-only: it cannot change, slow or break the control system.</dd>

<dt id="plc">PLC</dt>
<dd>Programmable logic controller: the industrial computer that runs pumps, valves and dosing according to its program and setpoints.</dd>

<dt id="primacy-agency">Primacy agency</dt>
<dd>The state agency that enforces drinking water rules for EPA, usually the state drinking water program.</dd>

<dt id="private-link">Private link</dt>
<dd>The unguessable address that gives access to a utility's results in Community, in place of an account. See <a href="/docs/community/privacy/">Privacy</a>.</dd>

<dt id="register">Register</dt>
<dd>A 16-bit value in a Modbus device: a setpoint, a level, a flow. Recorded as a raw number, before any scaling to engineering units.</dd>

<dt id="rra">RRA</dt>
<dd>Risk and Resilience Assessment, required by AWIA for systems serving more than 3,300 people.</dd>

<dt id="rtu">RTU</dt>
<dd>Remote terminal unit: a field controller at a well, tank or lift station, linked to the plant by radio, cellular or wire.</dd>
</dl>

## S–Z

<dl>
<dt id="safe-limits">Safe limits</dt>
<dd>The lowest and highest values you allow for a register, set in <a href="/docs/engine/configuration/#cfg-tags"><code>site.toml</code></a>. A write outside them is a critical alert.</dd>

<dt id="scada">SCADA</dt>
<dd>Supervisory control and data acquisition: the software and network that let operators watch and control the whole system from one place.</dd>

<dt id="setpoint">Setpoint</dt>
<dd>The target value a controller works to, such as chlorine dose or tank level. Changing one changes the process.</dd>

<dt id="shodan">Shodan</dt>
<dd>An internet search engine that records which devices answer on which ports. Attackers use it to find targets; Community uses it so utilities see what attackers see.</dd>

<dt id="sni">SNI</dt>
<dd>Server Name Indication: the server name a program sends in clear at the start of a TLS connection. Lets the engine see remote access tools without decrypting anything.</dd>

<dt id="tabletop">Tabletop exercise</dt>
<dd>A guided discussion where the team walks through a pretend incident to find gaps in the plan. About an hour. See <a href="/docs/community/self-check/#tabletop-exercise">Tabletop exercise</a>.</dd>

<dt id="tap">TAP</dt>
<dd>Test access point: a small device placed in a network cable that copies the traffic to a monitoring port. See <a href="/docs/engine/capture/#option-b-network-tap">Option B</a>.</dd>

<dt id="vpn">VPN</dt>
<dd>Virtual private network: an encrypted tunnel for remote access. With MFA, the safe way for vendors to connect.</dd>

<dt id="waterisac">WaterISAC</dt>
<dd>The Water Information Sharing and Analysis Center: threat information and guidance for water and wastewater utilities.</dd>
</dl>
