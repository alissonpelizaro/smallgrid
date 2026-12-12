---
title: Frequently asked questions
description: Straight answers about cost, safety, what SmallGrid can and cannot do, and how it fits with what a utility already has.
---

## For utilities

### Does it cost anything?

No. Both parts are open source under the [MIT license](/docs/project/license/). The engine runs on a laptop or small PC you may already have; Community needs only a web browser. The only cost is staff time: about 20 minutes for the self-check, a few hours to set up a capture.

### Can SmallGrid break my control system?

The engine cannot: it only reads files of traffic that a switch copied to it. It sends nothing to the control network. Community never touches the plant at all; it only reads data that internet search engines already collected.

The one step with any risk is **setting up the mirror port** on a switch, which is a configuration change on live equipment. Ask whoever maintains your switches, and do it during a maintenance window. See [Capture](/docs/engine/capture/).

### We are tiny. Is this really for us?

It was built for you. More than 92% of the 51,000 community water systems in the US serve 10,000 people or fewer, and most of them have no IT staff. Everything is written for an operator, not a security analyst: every alert and every finding says what to do now.

### Do I need the engine, Community, or both?

Start with [Community](/docs/community/overview/): it needs nothing installed and covers the most common ways small systems get attacked (internet exposure, default passwords, no plan). Add the [engine](/docs/engine/overview/) when you can get a copy of the control network traffic and want to know when something unusual happens on it.

### What happens if it finds something?

Every alert and finding comes with numbered steps. For anything that looks like an attack in progress: keep the water safe first (manual control, test the water), disconnect remote access, do not wipe anything, and call CISA at **1-888-282-0870** (24/7) or report@cisa.gov, then your state drinking water program. The [plan](/docs/community/self-check/#cyber-incident-response-plan) Community prints has your own contacts filled in.

### Does it replace our Risk and Resilience Assessment?

No. The self-check follows the federal *Top Cyber Actions* and is a good way to prepare, but the RRA required of systems over 3,300 people has its own scope. Community asks whether the cybersecurity part of your RRA is up to date.

### Does it make us compliant with anything?

No tool can do that by itself. SmallGrid helps you do the things regulators and federal agencies ask for, and gives you documents that show it: a plan, an exercise, a status report, an inventory.

## About the engine

### What hardware do I need?

A switch that can mirror a port (most managed switches can) or a network TAP, and a laptop or small PC with a spare network port, dedicated to the job if possible. See [Prepare the capture computer](/docs/engine/capture/#prepare-the-capture-computer).

### Does it work with my PLCs?

It decodes Modbus/TCP and DNP3, the two most common protocols in US water systems, and recognizes S7, EtherNet/IP, BACnet, OPC UA, IEC 104, Niagara Fox, Omron FINS, GE SRTP and Unitronics PCOM by port. Connection-level detections (new devices, remote access, scans, internet traffic) work whatever the protocol. See [Protocols](/docs/reference/protocols/).

### Is it real-time?

Not yet. The engine analyzes capture files, typically one per hour, so an alert arrives within about an hour of the event. Live capture is on the [roadmap](/docs/project/roadmap/).

### How long does it need to learn?

At least 24 hours for the hour-of-day check ([D4](/docs/engine/detections/#d4)); a week is better, because many plants do things only on certain days. Learn from a period with no known problems.

### Will it flood us with alerts?

It is built not to. Alerts are deduplicated (a repeat increases a counter instead of raising a new alert), anything in the baseline is normal by definition, and severities are tuned so that critical and high mean "look now". The [lab](/docs/engine/lab/) includes a normal day that must produce no alerts.

### Does it use AI?

The engine learns what is normal for your network (the baseline) and applies detections built on how real attacks on water systems happened. Version 0.1 sends nothing to any AI service and works offline. Every alert says which detection fired and why, so an operator can check it.

Plain-language explanations from a language model, grounded in CISA advisories and playbooks, are on the [roadmap](/docs/project/roadmap/) as an optional addition. The engine will keep working offline without them.

### Does it send our data anywhere?

No. The engine works on files on your computer, offline. Nothing is uploaded.

## About Community

### Who can see our answers?

Only people with your private link, and whoever runs the server you use. If that is a concern, run your own instance. See [Privacy](/docs/community/privacy/).

### Why does the exposure check say it sees a private address?

You are on a VPN, a phone hotspot, or a network that does not go straight to the internet; or the server is behind a proxy that is not configured. Open the page from a computer at the plant on its normal connection. If you run the server, see [reverse proxy](/docs/community/self-hosting/#behind-a-reverse-proxy).

### "Nothing open found": are we safe?

It is good news, not a guarantee. The data can be days old and only covers the address you checked. Run it from each internet connection the plant has, and turn on the monthly re-check.

### Can I check our system from home?

No. The check only looks up the address you are connecting from, so from home it would check your home. That is deliberate: it is what keeps the tool from being used against anyone else. Once you have checked the plant's address from the plant, *Check again* works from anywhere.

## About the project

### Who is behind it?

An independent open source project. It is not affiliated with, endorsed by or funded by EPA, CISA, the FBI, MITRE or any utility. See [Roadmap](/docs/project/roadmap/) and [Contributing](/docs/project/contributing/).

### How do I report a security problem in SmallGrid?

Privately, through GitHub. See [Security](/docs/project/security/).
