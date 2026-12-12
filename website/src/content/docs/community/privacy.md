---
title: Privacy and safety
description: What Community stores, how the private link works, what leaves the server, and how a utility deletes its data.
---

A utility telling a stranger's website where its weak spots are is a risk in itself. Community is built so that the answers stay with the utility, the tool cannot be turned against someone else, and deleting everything takes one button.

## No accounts, one private link

There is no sign-up, no password and no login. When a utility starts, it gets a private link like `https://check.example.org/a/fJW8Vt6ydJWzZkwC9apkcA`. The last part is a random token of 128 bits from the operating system's secure random generator: it cannot be guessed.

- Whoever has the link can see and change the utility's answers. **Bookmark it and share it only with people who should see the results.**
- Lose the link and the results cannot be recovered. There is deliberately no "forgot my link" email: it would make the email address a second way in.
- Pages behind the link are sent with `Referrer-Policy: no-referrer` (the link never leaks to other sites through links), `Cache-Control: no-store` (not kept in shared caches) and `X-Robots-Tag: noindex, nofollow` (not indexed by search engines).

## What is stored

| Data | Why | Required |
| --- | --- | --- |
| Profile: utility name, state, people served, system type, control network, remote access, manual operation time | To ask the right questions and fit the documents | Name is optional; the rest has a *Not sure* choice |
| Self-check answers | Status, priorities and documents | — |
| Contacts | To fill the plan and the exercise | Optional |
| Email | Only for the monthly re-check | Optional |
| Checked addresses and their findings | To show history and to tell new findings from old ones | Only if the utility runs the check |

Nothing else: no tracking, no analytics, no cookies, no third-party scripts, fonts or images. The server's own access logs, if any, are up to whoever runs the instance.

## What leaves the server

- **The address being checked**, sent to the exposure data provider (Shodan InternetDB by default) when the utility presses *Check this address*, and again monthly for utilities that turned on the re-check. Nothing else about the utility is sent.
- **A download of the CISA KEV catalog**, which sends nothing about anyone.
- **The monthly email**, through the server's mail provider, to the address the utility gave.

## Cannot be turned against others

The exposure check only looks up the address the visitor is connecting from, or one the utility already proved that way. Nobody can use it to look up another utility, a neighbor or a competitor. It uses data that internet search engines already collected and **never scans or connects** to anything. See [Only your own address](/docs/community/exposure/#only-your-own-address).

## Delete my data

*Settings → Delete my data* removes the utility's row and every exposure check stored for it, immediately. The private link stops working. Copies may survive in the operator's backups until those expire; ask the operator of the instance about their retention.

## For those who run an instance

You are responsible for the data you hold. In particular:

- Serve it over HTTPS only, behind a correctly configured [reverse proxy](/docs/community/self-hosting/#behind-a-reverse-proxy).
- Restrict access to the database file and its backups, encrypt backups, and keep them only as long as needed.
- Do not add analytics or third-party resources to the templates: the Content Security Policy blocks them anyway.
- Publish who runs the instance and how to contact you.

Utilities with strict requirements can run their own instance on a computer they control; it needs nothing but outbound HTTPS. See [Self-hosting](/docs/community/self-hosting/).
