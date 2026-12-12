---
title: Internet exposure check
description: How Community finds what the internet can see at a plant's address without scanning it, how findings are classified, and the monthly re-check.
---

Attackers find water systems with internet search engines that catalog every device answering on the internet. The exposure check looks the plant's address up in the same kind of data, so the utility sees what an attacker sees.

**It never scans the plant and never connects to its equipment.** The data was already collected by the search engine; Community only asks for it.

<figure class="plate">
  <a class="plate-view cut" style="--cut: 600px" href="/images/screens/community-exposure.webp" title="Open full size"><img src="/images/screens/community-exposure.webp" alt="Exposure page: the visitor's address, a Check this address button, and results from demo data: two critical findings (listed as an industrial control system; Unitronics PCOM on port 20256) and a high finding for known exploited vulnerability CVE-2023-6448." width="1600" height="1562"></a>
  <figcaption><span class="plate-tag" aria-hidden="true"><b>1</b><i>C-203</i></span><span class="plate-title">Exposure results</span><span class="plate-note">Demo provider data · fictional utility · Scale: NTS</span></figcaption>
</figure>

## Run it from the plant

1. On a computer at the plant, using the plant's normal internet connection (not a phone on cellular data, not a home connection), open the utility's private link and go to *Internet exposure*.
2. The page shows the address it sees. Press **Check this address**.
3. Read the results, most urgent first. Each finding says what it is and what to do.

If the plant has more than one internet connection (for example one for the office and one for remote access to the control system), run the check from each.

## Only your own address

The check only looks up **the address the request comes from**. Opening the page from an address is how a utility shows it controls it. That keeps the tool from being used to look up somebody else's network.

| Situation | What happens |
| --- | --- |
| The page is opened from a private address (10.x, 192.168.x, a VPN...) | Nothing to look up. The page asks you to open it from the plant's normal connection. |
| Someone tries to check an address they never visited from | Refused: *You can only check addresses you visited this page from.* |
| An address checked before, from somewhere else | Allowed: *Check again* works for any address already proven for this utility. |
| A check ran in the last 10 minutes for this utility | Asked to wait. The interval is `SMALLGRID_CHECK_COOLDOWN`. |
| The data service does not answer | *Try again later.* The failure is recorded, nothing else changes. |

Behind a reverse proxy, the server must be told how many proxies to trust to see the visitor's real address; see [`SMALLGRID_TRUSTED_PROXY_HOPS`](/docs/community/self-hosting/#behind-a-reverse-proxy).

## Data sources

| Provider | Setting | Notes |
| --- | --- | --- |
| Shodan InternetDB | `internetdb` (default) | Free, no API key. Open ports, tags, vulnerabilities and software identifiers, refreshed about weekly. Check its terms before running a public or commercial service. |
| Shodan host API | `shodan` | Needs a paid API key (`SHODAN_API_KEY`). Richer and fresher data. |
| Demo data | `demo` | A fixed answer for any address, including private ones: an industrial device on port 20256, VNC, a web page and a known exploited vulnerability. For trying the app and for training. |
| None | `none` | The exposure check is turned off. |

Vulnerabilities are checked against the [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). The catalog is cached on disk and refreshed daily when a check runs; `smallgrid-community kev-update` refreshes it on demand.

## How findings are classified

| Finding | Severity |
| --- | --- |
| An [industrial protocol port](/docs/reference/protocols/#industrial-ports) is open: Modbus, DNP3, S7, EtherNet/IP, IEC 104, BACnet, OPC UA, Niagara Fox, Omron FINS, GE SRTP, Unitronics PCOM | Critical |
| The search engine tags the address as an industrial control system | Critical |
| Telnet (23), Remote Desktop (3389), VNC (5900–5903), TeamViewer (5938) | High |
| A vulnerability listed in the CISA KEV catalog | High |
| FTP (21), Windows file sharing (139, 445), SQL Server (1433), MySQL (3306), PostgreSQL (5432) | High |
| SSH (22) | Medium |
| SNMP (161), UPnP (1900), unencrypted web page (80, 8080) | Medium |
| Any other open port | Medium |
| Other reported vulnerabilities, not in KEV (guessed from software versions, not confirmed) | Medium, grouped in one finding |
| HTTPS (443, 8443), IPsec VPN (500, 4500), OpenVPN (1194) | Info: fine if patched and protected with multi-factor authentication |
| Nothing found | Info: *Nothing open found at this address* |

Critical and high findings are counted as **urgent** on the dashboard and on the board report. Each finding carries a fix written for the operator, for example:

> Ask your IT provider or integrator to block port 20256 on your firewall or router today. If someone needs this access, use a VPN with multi-factor authentication instead. Then check the device settings and change its password.

> [!IMPORTANT]
> "Nothing open found" means the search engine has nothing on record for that address. It is good news, not a guarantee: data can be a few days old, and a device can be reachable through another connection. Check again after any change to the network or to remote access.

## Monthly re-check

A utility can enter an email address in *Settings*. Then, every time the server runs `smallgrid-community recheck` (monthly, from cron):

1. Every address the utility has checked is looked up again.
2. Each result is compared with the previous one for that address.
3. If something **new** shows up, and it is not just *info*, the utility gets one email with each new finding, what to do, a link to the details and CISA's 24/7 number.

No change, no email. Removing the email in *Settings* turns the re-check off. See [scheduling it](/docs/community/self-hosting/#schedule-the-monthly-re-check).

## History

The exposure page lists the addresses checked before, with a *Check again* button, and keeps every check (time, source, findings, any error) so a utility can show progress: four urgent findings in March, none in April.
