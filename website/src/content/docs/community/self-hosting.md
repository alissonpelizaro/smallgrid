---
title: Self-hosting Community
description: Run SmallGrid Community for one utility or for a whole state, with configuration, reverse proxy, systemd, the monthly re-check, email, backups and upgrades.
---

Community is one small Python process with a SQLite file. It runs comfortably on the smallest cloud server or on an office computer. A state primacy agency, a rural water association, a technical assistance provider or a consultant can run one instance for many utilities; each utility only ever sees its own private link.

## Requirements

- Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).
- Outbound HTTPS to `internetdb.shodan.io` (or `api.shodan.io`) and `www.cisa.gov`, for the exposure check and the KEV catalog.
- For a public service: a domain name, a TLS reverse proxy (Caddy or nginx below), and an SMTP account for the monthly emails.

Community imports the engine's protocol tables, so it is installed from the repository, next to the engine.

## Run it

```bash
git clone https://github.com/alissonpelizaro/smallgrid.git
cd smallgrid/community
uv sync

# Try it with demo data: any address, including your own private one, gets sample findings
SMALLGRID_EXPOSURE_PROVIDER=demo uv run smallgrid-community serve

# Real lookups (Shodan InternetDB)
uv run smallgrid-community serve --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. `serve` listens on `127.0.0.1:8000` by default; `--host` and `--port` change it. `GET /healthz` answers `{"ok": true}` for load balancers and uptime checks.

| Command | What it does | Exit code |
| --- | --- | --- |
| `smallgrid-community serve [--host H] [--port P]` | Runs the web app | — |
| `smallgrid-community recheck` | Re-checks every address of every utility that gave an email, and emails what is new | 1 if any lookup failed |
| `smallgrid-community kev-update` | Downloads the CISA Known Exploited Vulnerabilities catalog | 1 if the download failed |
| `smallgrid-community --version` | Prints the version | 0 |

## Configuration

All settings are environment variables. Each has a safe default for local use.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SMALLGRID_DB` | `community.db` | SQLite database file. The folder must exist. |
| `SMALLGRID_DATA_DIR` | `data` | Cache folder for the KEV catalog (`kev.json`) |
| `SMALLGRID_EXPOSURE_PROVIDER` | `internetdb` | `internetdb` (free, no key), `shodan` (needs `SHODAN_API_KEY`), `demo` or `none` |
| `SHODAN_API_KEY` | | Shodan API key, for the `shodan` provider |
| `SMALLGRID_TRUSTED_PROXY_HOPS` | `0` | Number of reverse proxies in front of the app. See [below](#behind-a-reverse-proxy). |
| `SMALLGRID_BASE_URL` | `http://localhost:8000` | Public URL of the app, used in links inside emails |
| `SMALLGRID_CHECK_COOLDOWN` | `600` | Seconds between two exposure checks of one utility |
| `SMTP_HOST` | | Mail server. Without it, emails are printed to the console instead of sent. |
| `SMTP_PORT` | `587` | Mail server port. The connection is upgraded with STARTTLS. |
| `SMTP_USER`, `SMTP_PASSWORD` | | Login for the mail server, if it needs one |
| `SMTP_FROM` | `SmallGrid <no-reply@localhost>` | Sender of the monthly emails |

A sample environment file, `/etc/smallgrid-community.env`, readable only by the service user:

```ini
SMALLGRID_DB=/var/lib/smallgrid-community/community.db
SMALLGRID_DATA_DIR=/var/lib/smallgrid-community/data
SMALLGRID_BASE_URL=https://check.example.org
SMALLGRID_TRUSTED_PROXY_HOPS=1
SMTP_HOST=smtp.example.org
SMTP_USER=smallgrid@example.org
SMTP_PASSWORD=change-me
SMTP_FROM="SmallGrid Community <smallgrid@example.org>"
```

Quote values that contain spaces or `<`, as above: the same file is read by systemd and by the shell in the cron jobs below.

> [!CAUTION]
> Check the terms of the exposure data provider before you run a public or commercial service. Shodan InternetDB is free, but its terms decide how it may be used.

## Behind a reverse proxy

The exposure check works on **the visitor's own address**, so the app has to see it. Behind a reverse proxy, every request comes from the proxy, unless you tell the app how many proxies to trust with `SMALLGRID_TRUSTED_PROXY_HOPS`. The app then reads the visitor's address from that position, counted from the right, in `X-Forwarded-For`.

| Setup | `SMALLGRID_TRUSTED_PROXY_HOPS` |
| --- | --- |
| Visitors connect straight to the app | `0` |
| Caddy or nginx in front of the app | `1` |
| A CDN or load balancer, then nginx, then the app | `2` |

> [!WARNING]
> Get this number right. Too low, and everyone looks like the proxy (a private address), so nobody can run a check. Too high, and a visitor can type any address into `X-Forwarded-For` and look up a network that is not theirs. The app's own server ignores proxy headers; only this setting decides.

Caddy, which gets and renews the TLS certificate by itself:

```text
check.example.org {
    reverse_proxy 127.0.0.1:8000
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name check.example.org;
    # ssl_certificate and ssl_certificate_key here

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

After setting it up, open the exposure page from your phone on cellular data: it should show the phone's public address, not the proxy's.

## Run it as a service

A systemd unit, `/etc/systemd/system/smallgrid-community.service`, with the code in `/opt/smallgrid` and a dedicated user:

```ini
[Unit]
Description=SmallGrid Community
After=network-online.target
Wants=network-online.target

[Service]
User=smallgrid
Group=smallgrid
WorkingDirectory=/opt/smallgrid/community
EnvironmentFile=/etc/smallgrid-community.env
ExecStart=/opt/smallgrid/community/.venv/bin/smallgrid-community serve --host 127.0.0.1 --port 8000
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/smallgrid-community

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd --system --home /var/lib/smallgrid-community smallgrid
sudo install -d -o smallgrid -g smallgrid -m 750 /var/lib/smallgrid-community /var/lib/smallgrid-community/data
sudo systemctl daemon-reload
sudo systemctl enable --now smallgrid-community
curl -s http://127.0.0.1:8000/healthz
```

## Schedule the monthly re-check

`recheck` looks again at every address of every utility that gave an email, and sends one email per utility only when something new and not *info* shows up. `kev-update` keeps the KEV catalog current (the app also refreshes it when it is more than a day old). Run both from cron as the service user, with the same environment:

```text
# /etc/cron.d/smallgrid-community
# m  h  dom mon dow user       command
15   6  *   *   *   smallgrid  set -a; . /etc/smallgrid-community.env; cd /opt/smallgrid/community && .venv/bin/smallgrid-community kev-update >/dev/null
30   6  1   *   *   smallgrid  set -a; . /etc/smallgrid-community.env; cd /opt/smallgrid/community && .venv/bin/smallgrid-community recheck
```

`recheck` prints a one-line summary, for example `utilities: 12, addresses: 15, emails: 2, errors: 0`, and exits with 1 if any lookup failed, so cron's mail or your monitoring can catch it.

To see what the emails look like before setting up SMTP, leave `SMTP_HOST` empty and run `recheck`: each email is printed to the console.

## Back up the database

Everything is in one SQLite file. Back it up with SQLite's own backup command, which is safe while the app is running:

```bash
sqlite3 /var/lib/smallgrid-community/community.db ".backup '/var/backups/community-$(date +%F).db'"
```

The database holds utility profiles, answers, contacts, email addresses, checked addresses and their findings. Treat backups as sensitive: encrypt them and keep them only as long as needed. See [Privacy](/docs/community/privacy/).

## Upgrade

```bash
cd /opt/smallgrid
git pull
cd community && uv sync
sudo systemctl restart smallgrid-community
```

Tables are created when the app starts if they do not exist. Read the release notes before upgrading a public instance.

## Security notes

- Pages are sent with a strict Content Security Policy (`default-src 'self'`, no frames, no outside forms), `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY`. Private pages (`/a/...`) also get `Cache-Control: no-store` and `X-Robots-Tag: noindex, nofollow`.
- There is no admin interface and no API documentation endpoint.
- Keep the app bound to `127.0.0.1` and let the reverse proxy face the internet.
- Rate-limit `POST` requests at the proxy if you run a public instance.
