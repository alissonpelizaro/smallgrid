---
title: Security policy
description: How to report a vulnerability in SmallGrid, what to expect, and the security commitments the engine and Community are built on.
---

SmallGrid is meant to run inside critical infrastructure networks and to hold sensitive information about small utilities. Security reports are taken seriously.

## Report a vulnerability

Report vulnerabilities **privately through GitHub**: open the [Security tab](https://github.com/alissonpelizaro/smallgrid/security) of the repository and choose **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it (a capture file helps for the engine), and its impact. You will get an acknowledgement within **5 business days** and updates until it is fixed. With your permission, you will be credited in the release notes.

## In scope

- Input that crashes the engine or makes it hang: malformed or hostile pcap, pcapng, Modbus, DNP3, DNS or TLS data.
- Anything that makes the engine send traffic.
- In Community: access to another utility's data, guessing or leaking private links, checking an address that was not proven, cross-site scripting, request forgery, header or proxy trust problems.
- Unsafe defaults in the documented deployment.

Issues in the exposure data provider, in Shodan or in the CISA KEV feed themselves should go to those organizations.

## Design commitments

**Engine**

- It only reads traffic. It never sends packets to the monitored network.
- It has no third-party runtime dependencies.
- Malformed or hostile traffic must never crash it; any input that does is a bug worth reporting.
- It works offline. Nothing is uploaded.

**Community**

- It never scans or connects to a utility's equipment. It only looks up the visitor's own, proven address in data internet search engines already collected.
- Private links use 128-bit random tokens. There are no passwords to steal.
- Strict Content Security Policy, no third-party resources, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`; private pages are `no-store` and `noindex`.
- A utility can delete all its data at any time.

See [Privacy and safety](/docs/community/privacy/) and [Self-hosting](/docs/community/self-hosting/#security-notes).

## If you think a utility is under attack

This page is about bugs in SmallGrid. If a water system is under attack, contact **CISA** at report@cisa.gov or **1-888-282-0870** (24/7), the FBI, and the state drinking water program.
