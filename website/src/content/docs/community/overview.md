---
title: Community overview
description: SmallGrid Community is a free web app that walks a small utility through the eight Top Cyber Actions, checks what the internet can see at the plant, and prints the documents a utility needs.
---

SmallGrid Community is a web app for utilities that have no security staff and no budget for one. It needs nothing installed at the plant, no account and no security background. In about 20 minutes a utility finds out what to fix first, sees what the internet can see at its address, and prints an incident response plan its staff can use.

It is the starting point. The [engine](/docs/engine/overview/) watches the control network itself; Community covers everything a utility can do before it has, or instead of having, a monitoring computer.

<figure class="plate">
  <a class="plate-view cut" style="--cut: 460px" href="/images/screens/community-landing.webp" title="Open full size"><img src="/images/screens/community-landing.webp" alt="SmallGrid Community start page: 'A free cybersecurity check for small water systems', with a short form asking for utility name, state, people served and what the utility runs." width="1600" height="1125"></a>
  <figcaption><span class="plate-tag" aria-hidden="true"><b>1</b><i>C-201</i></span><span class="plate-title">Start page</span><span class="plate-note">Demo data · fictional utility · Scale: NTS</span></figcaption>
</figure>

## What it does

| Part | What the utility gets | Sheet |
| --- | --- | --- |
| Self-check | 22 or 23 plain-language questions built on the EPA, CISA and FBI *Top Cyber Actions for Securing Water Systems*. A status for each of the eight actions, and the three things to fix first, with rough cost and effort. | [C-202](/docs/community/self-check/) |
| Internet exposure check | What internet search engines have recorded at the plant's public address: industrial protocols, remote desktop, VNC, file sharing, known exploited vulnerabilities. Passive: it never scans or connects to the plant. | [C-203](/docs/community/exposure/) |
| Incident response plan | A printable plan filled with the utility's own contacts: who is in charge, the first hour, running the plant by hand, recovery. | [C-202](/docs/community/self-check/#documents) |
| Tabletop exercise | A one-hour exercise with four scenarios, the suggested one chosen to fit the system. | [C-202](/docs/community/self-check/#documents) |
| Board report | A one-page status for the board or city council: the eight actions, exposure, priorities, free help and funding. | [C-202](/docs/community/self-check/#documents) |
| Monthly re-check | An email only when something new is open at the plant's address. Optional. | [C-203](/docs/community/exposure/#monthly-re-check) |

## How a utility uses it

1. **Start.** Open the app and answer six short questions about the system: state, people served, drinking water or wastewater, whether there is a control system on a network, whether anyone connects remotely, and how long the plant could run by hand.
2. **Bookmark the private link.** There is no account. The app gives the utility a private link; it is the only way back to the results. See [Privacy](/docs/community/privacy/).
3. **Answer the self-check.** Eight short steps, one per action. Each answer that is not "Yes" shows what to do and what it costs.
4. **Run the exposure check from the plant.** Open the exposure page from a computer at the plant, on the plant's normal internet connection, and press *Check this address*.
5. **Fill in the contacts and print.** Ten contacts (incident lead, integrator, IT provider, state program, FBI field office, insurance...) fill the plan and the exercise. Print the plan and keep copies at the plant and in the office.
6. **Come back.** Repeat the self-check at least once a year, run the tabletop exercise, and turn on the monthly re-check if you want an email when something changes.

## Who runs it

Community is a small Python web app (FastAPI, Jinja2 templates, SQLite, no JavaScript framework). Anyone can run it: a state primacy agency, a rural water association, a circuit rider program, a consultant, or a utility for itself. See [Self-hosting](/docs/community/self-hosting/).

> [!NOTE]
> The answers are self-reported and the exposure data comes from internet search engines. Community helps a utility find and fix gaps; it is not an audit, a certification, or a substitute for the Risk and Resilience Assessment required of larger systems.

## What it is built on

- [Top Cyber Actions for Securing Water Systems](/docs/reference/top-cyber-actions/), EPA, CISA and FBI, 2024.
- The [Water and Wastewater Sector Incident Response Guide](https://www.cisa.gov/resources-tools/resources/water-and-wastewater-sector-incident-response-guide), CISA, FBI and EPA, for the plan.
- The [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), for the exposure check.
- [Shodan InternetDB](https://internetdb.shodan.io/docs), free internet search data, for the exposure check.
