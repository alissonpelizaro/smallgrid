---
title: Self-check and documents
description: The 23 self-check questions, how statuses and priorities are worked out, and the plan, tabletop exercise and board report Community prints.
---

The self-check follows the eight *Top Cyber Actions for Securing Water Systems* published by EPA, CISA and the FBI. Every question is phrased so that **Yes** is the safe answer. Every answer that is not *Yes* shows what to do about it, written for an operator, with a rough cost and effort so a small utility can plan.

<figure class="plate">
  <a class="plate-view cut" style="--cut: 520px" href="/images/screens/community-assess.webp" title="Open full size"><img src="/images/screens/community-assess.webp" alt="Self-check step 3 of 8, Change default passwords immediately: three questions answered Partly, No and No, each followed by a 'What to do' box with cost and effort." width="1600" height="1312"></a>
  <figcaption><span class="plate-tag" aria-hidden="true"><b>1</b><i>C-202</i></span><span class="plate-title">One step of the self-check</span><span class="plate-note">Demo data · fictional utility · Scale: NTS</span></figcaption>
</figure>

## Answers

Each question takes one of four answers: **Yes**, **Partly**, **No** or **Not sure**. *Not sure* is a real answer, not a skipped one: if nobody at the utility knows whether the PLC passwords were changed, that is worth finding out.

Answers are saved at the end of each step. A utility can stop at any time and come back through its private link.

## The questions

### 1. Reduce exposure to the public-facing internet

| Question | Effort |
| --- | --- |
| Is your control system kept off the internet, with no direct connection from outside to the HMI, PLCs or SCADA computer? | Free to low cost · a few hours with your IT provider or integrator |
| When vendors or staff connect remotely, do they use a VPN with multi-factor authentication? | Low cost · one day with your integrator |
| Is remote access turned off when nobody needs it? | Free · a process change |

### 2. Conduct regular cybersecurity assessments

| Question | Effort |
| --- | --- |
| Do you repeat a cybersecurity check like this one at least once a year? | Free · about 30 minutes a year |
| Are you signed up for CISA's free weekly vulnerability scanning (Cyber Hygiene)? | Free · one email |
| Is the cybersecurity part of your Risk and Resilience Assessment (America's Water Infrastructure Act) up to date? *Asked only of systems serving 3,301 people or more.* | Free · part of your existing review |

### 3. Change default passwords immediately

| Question | Effort |
| --- | --- |
| Have the factory default passwords been changed on every PLC, HMI, router, modem and remote access tool? | Free · a few hours |
| Does each person have their own login, instead of a shared one? | Free · a few hours |
| Is multi-factor authentication turned on for email and remote access? | Usually free · under an hour per person |

### 4. Conduct an inventory of OT and IT assets

| Question | Effort |
| --- | --- |
| Do you have a current list of your control equipment (PLCs, HMIs, radios, modems) with make, model and firmware version? | Free · one or two days |
| Do you have a list of office computers and who looks after them? | Free · a few hours |
| Do you have a simple drawing of how the office network, the control network and the internet connect? | Free to low cost · a few hours |

> [!TIP]
> The [engine's inventory](/docs/engine/cli/#smallgrid-inventory) builds most of the control equipment list from a traffic capture: addresses, makers, roles, protocols and who talks to whom.

### 5. Develop and exercise incident response and recovery plans

| Question | Effort |
| --- | --- |
| Do you have a written cyber incident response plan, with phone numbers, that staff can find without a computer? | Free · about an hour |
| Can you run the plant by hand (manual operations) if the control system stops working? | Free · a few days of staff time |
| Have you practiced the plan, for example with a tabletop exercise, in the last 12 months? | Free · one hour |

### 6. Back up OT and IT systems

| Question | Effort |
| --- | --- |
| Do you have copies of your PLC programs, HMI project files and device settings? | Free · ask your integrator |
| Are backups of office systems (billing, email, files) kept offline or somewhere ransomware cannot reach? | Low cost · a few hours to set up |
| Have you tested restoring from a backup in the last 12 months? | Free · a few hours |

### 7. Reduce exposure to vulnerabilities

| Question | Effort |
| --- | --- |
| Are office computers, the router and the firewall updated at least monthly? | Free · ongoing |
| Do you have a plan with your integrator to apply security updates to HMIs and PLCs? | Low cost · part of maintenance |
| Is antivirus or endpoint protection running on HMI and office computers? | Free to low cost · under an hour |

### 8. Conduct cybersecurity awareness training

| Question | Effort |
| --- | --- |
| Has everyone with a computer login had basic cybersecurity training in the last 12 months? | Free · 30 to 60 minutes per person |
| Do staff know who to call if something looks wrong on a computer or on the HMI? | Free · 10 minutes |

## Status of each action

The dashboard shows one status per action, from the answers to its questions:

| Status | When |
| --- | --- |
| **Done** | Every question is answered *Yes* |
| **In progress** | At least one *Yes* or *Partly*, but not all *Yes* |
| **Needs work** | Answered, with no *Yes* and no *Partly* |
| **Not answered** | No answer yet (*Not assessed* on the board report) |

## What to fix first

Community picks the first things to work on from every answer that is not *Yes*:

1. *No* comes before *Not sure*, which comes before *Partly*.
2. Within the same answer, actions are taken in order of urgency: reduce internet exposure (1), change default passwords (3), plans (5), backups (6), vulnerabilities (7), inventory (4), assessments (2), training (8).

The dashboard shows the top three; the board report shows the top five. The order reflects how attacks on small water systems have actually happened: control systems reachable from the internet, with default passwords, at utilities that had no plan for running by hand.

<figure class="plate">
  <a class="plate-view cut" style="--cut: 560px" href="/images/screens/community-dashboard.webp" title="Open full size"><img src="/images/screens/community-dashboard.webp" alt="Community dashboard for Pine Hollow Water District: 22 of 22 questions answered, the eight actions with their status, 4 urgent internet exposure findings, and a 'What to fix first' list." width="1600" height="1438"></a>
  <figcaption><span class="plate-tag" aria-hidden="true"><b>2</b><i>C-202</i></span><span class="plate-title">Dashboard</span><span class="plate-note">Demo data · fictional utility · Scale: NTS</span></figcaption>
</figure>

## Documents

Every document is a plain web page made for printing (*Print this plan*). They use the utility's profile, answers and contacts, so they change as the utility makes progress.

### Contacts

Ten contacts fill the plan and the exercise. Fill in what you have; empty ones print as blank lines to write on.

| Contact | What to put |
| --- | --- |
| Incident lead | The person in charge during a cyber incident, for example the chief operator |
| Backup incident lead | Who takes over if the lead cannot be reached |
| Manager or board contact | Who decides on spending and talks to the public |
| SCADA integrator or control system vendor | Company, contact name, 24/7 phone |
| IT provider | Company or person who looks after office computers and the router |
| State drinking water program | Your primacy agency's phone number |
| FBI field office | Find yours at fbi.gov/contact-us/field-offices |
| Local police / emergency management | Non-emergency number; call 911 for emergencies |
| Cyber insurance | Carrier, policy number and claims phone, if you have a policy |
| WaterISAC | Only if your utility is a member |

CISA's 24/7 contact (report@cisa.gov, 1-888-282-0870, cisa.gov/report) is printed on every page of the app.

### Cyber incident response plan

Based on the *Water and Wastewater Sector Incident Response Guide* (CISA, FBI, EPA, 2024), in seven short sections:

1. **When to use this plan**: the signs, such as the mouse moving by itself on the HMI, a ransom note, or a call from CISA.
2. **Who is in charge**: the incident lead and backup, from your contacts.
3. **The first hour**: keep the water safe, cut outside access, do not wipe anything, make the calls in order, write everything down.
4. **Contacts**: the full table.
5. **Running the plant by hand**: how long you said you could, with a warning when that is less than 8 hours or unknown.
6. **Recovery**: restore from known good copies, change passwords, compare setpoints with printed copies before going back to automatic.
7. **Afterwards**: a review within two weeks, and a note about upcoming federal incident reporting rules (CIRCIA).

<figure class="plate">
  <a class="plate-view cut" style="--cut: 520px" href="/images/screens/community-plan.webp" title="Open full size"><img src="/images/screens/community-plan.webp" alt="Printable cyber incident response plan for Pine Hollow Water District, TX: when to use this plan, who is in charge with names and phone numbers, the first hour in five steps, and the contacts table." width="1600" height="1562"></a>
  <figcaption><span class="plate-tag" aria-hidden="true"><b>3</b><i>C-202</i></span><span class="plate-title">Incident response plan</span><span class="plate-note">Demo data · fictional utility and 555 numbers · Scale: NTS</span></figcaption>
</figure>

### Tabletop exercise

A one-hour exercise for the operators, the manager and, by phone, the integrator or IT provider. One person reads each step aloud and asks the questions; the team answers as if it were real; gaps are written down and the three most important get an owner and a date.

| Scenario | Suggested when |
| --- | --- |
| Someone else is moving the mouse on the HMI | Anyone connects to the control system remotely, or the utility is not sure |
| A strange message appears on a PLC screen | There is a control system and no remote access |
| Ransomware locks the office computers | The control system is not on a network. The other three scenarios need one and are hidden. |
| A vendor's account is used to log in at night | Never suggested first; pick it from *Other scenarios* |

Each scenario has the situation, what happens next, questions for the team, what a good response looks like, the utility's contacts and space for the gaps found.

<figure class="plate">
  <a class="plate-view cut" href="/images/screens/community-tabletop.webp" title="Open full size"><img src="/images/screens/community-tabletop.webp" alt="Tabletop exercise page: 'Someone else is moving the mouse on the HMI', with how to run it, the situation and what happens next." width="1600" height="1438"></a>
  <figcaption><span class="plate-tag" aria-hidden="true"><b>4</b><i>C-202</i></span><span class="plate-title">Tabletop exercise</span><span class="plate-note">Demo data · fictional utility · Scale: NTS</span></figcaption>
</figure>

### Board report

*Cybersecurity status*, one page for the board or city council: a summary, the status of the eight actions, urgent internet exposure findings, the top five priorities, free help (CISA Cyber Hygiene, EPA and CISA assessments, the state rural water association) and funding to ask about (Drinking Water State Revolving Fund, State and Local Cybersecurity Grant Program).

<figure class="plate">
  <a class="plate-view cut" href="/images/screens/community-report.webp" title="Open full size"><img src="/images/screens/community-report.webp" alt="One-page Cybersecurity status report: summary, a table of the eight actions with their status, internet exposure counts and the urgent findings." width="1600" height="1562"></a>
  <figcaption><span class="plate-tag" aria-hidden="true"><b>5</b><i>C-202</i></span><span class="plate-title">Board report</span><span class="plate-note">Demo data · fictional utility · Scale: NTS</span></figcaption>
</figure>

## Editing the profile

*Settings* holds the profile (name, state, people served, system type, control network, remote access, manual operation time), the email for the monthly re-check, and *Delete my data*. Changing the population can add or remove the Risk and Resilience Assessment question; changing the control network or remote access answers changes the suggested tabletop scenario.
