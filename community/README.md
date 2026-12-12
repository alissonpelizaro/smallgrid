# SmallGrid Community

A free cybersecurity self-check for small water and wastewater utilities. No hardware, no account,
no security background needed.

- **Guided self-check** built on the EPA/CISA/FBI *Top Cyber Actions for Securing Water Systems*:
  plain-language questions, a status for each of the eight actions, and what to fix first, with
  rough cost and effort.
- **Internet exposure check**: shows what attackers can see at the plant's public address
  (industrial protocols, remote desktop, VNC, file sharing...), cross-checked with the CISA Known
  Exploited Vulnerabilities catalog. Passive: it uses Shodan data and never scans the address.
- **Printable documents**: a cyber incident response plan filled with the utility's own contacts,
  a one-hour tabletop exercise (four scenarios, chosen to fit the system), and a one-page report for
  the board or city council.
- **Monthly re-check** by email, sent only when something new is exposed.

## Run it

```bash
uv sync
SMALLGRID_EXPOSURE_PROVIDER=demo uv run smallgrid-community serve   # demo data, any address
uv run smallgrid-community serve                                    # real lookups (Shodan InternetDB)
```

Open http://127.0.0.1:8000.

Monthly re-check (run from cron) and KEV catalog refresh:

```bash
uv run smallgrid-community recheck
uv run smallgrid-community kev-update
```

## Configuration

All settings are environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SMALLGRID_DB` | `community.db` | SQLite database file |
| `SMALLGRID_DATA_DIR` | `data` | Cache folder (KEV catalog) |
| `SMALLGRID_EXPOSURE_PROVIDER` | `internetdb` | `internetdb` (free, no key), `shodan` (needs `SHODAN_API_KEY`), `demo` or `none` |
| `SHODAN_API_KEY` | | Shodan API key, for the `shodan` provider |
| `SMALLGRID_TRUSTED_PROXY_HOPS` | `0` | Number of reverse proxies in front of the app; needed to see the visitor's real address |
| `SMALLGRID_BASE_URL` | `http://localhost:8000` | Public URL, used in emails |
| `SMALLGRID_CHECK_COOLDOWN` | `600` | Seconds between exposure checks for one utility |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | | Email delivery; without `SMTP_HOST`, emails are printed to the console |

Check the terms of the exposure data provider before running a public service.

## Privacy and safety

- Each utility gets a private link with a 128-bit random token; there are no accounts and no
  tracking. Pages behind the link are `no-store`, `noindex` and sent with `Referrer-Policy:
  no-referrer`, so the link never leaks to other sites.
- The exposure check only looks up the address the visitor comes from. A utility proves it controls
  an address by opening the page from it, so the tool cannot be used to profile someone else's
  network.
- Utilities can delete all their data from Settings at any time.

## Development

```bash
uv sync
uv run pytest
```

FastAPI, Jinja2 templates, SQLite, no JavaScript framework (one small script for the print button).
The content of the self-check lives in `actions.py`, the documents in `documents.py` and the
templates.
