---
title: Contributing
description: How to help SmallGrid, from operator feedback to new detections, and how to set up, test and submit changes to the engine, Community and this website.
---

SmallGrid gets better through people who know small water systems. You do not need to write code to help.

## Ways to help

| You are | Most useful contribution |
| --- | --- |
| An operator or manager | Try the self-check or the lab and tell us what was confusing, missing or wrong. Plain-language feedback is as valuable as code. |
| An integrator or vendor | Which PLCs, protocols and remote access tools you find at small plants; what normal looks like on their networks. |
| Someone with captures | Anonymized captures from real small-utility networks, shared with the owner's permission. They are the best test the engine can get. |
| A developer | New lab scenarios, decoders, detections, remote access domains, maker (OUI) entries, bug fixes. |
| A writer | Clearer docs, and corrections when something here does not match what the software does. |

Start with an [issue](https://github.com/alissonpelizaro/smallgrid/issues) to discuss anything bigger than a small fix.

> [!CAUTION]
> Never attach a raw capture from a real utility to a public issue. Captures reveal addresses, devices, setpoints and sometimes passwords. Open an issue describing what you have and we will agree on a private way to share it, after anonymization.

## Repository layout

```text
smallgrid/
├── engine/      Python package `smallgrid`: decoders, baseline, detections, reports, lab
├── community/   Python package `smallgrid-community`: the web app (FastAPI, Jinja2, SQLite)
├── website/     This site (Astro + Pagefind) and the docs, in src/content/docs
└── .github/     CI for the engine, Community and the website
```

## Engine and Community

Requirements: Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
cd engine
uv sync
uv run pytest -q        # unit tests
uv run smallgrid lab    # all lab scenarios must still pass

cd ../community
uv sync
uv run pytest -q
SMALLGRID_EXPOSURE_PROVIDER=demo uv run smallgrid-community serve
```

CI runs the engine tests and the lab on Python 3.11, 3.12 and 3.13, and the Community tests on 3.12.

### Ground rules

- **Passive only.** Nothing may send packets to a monitored network or scan anyone's address. Pull requests that do will not be merged.
- **No runtime dependencies in the engine.** It must install anywhere with the standard library. Dependencies for tests and tools are fine.
- **Hostile input must not crash anything.** Decoders read traffic an attacker controls: check lengths, and return nothing rather than raise.
- **Plain language.** Alert titles, explanations and steps are written for an operator on shift, not a security analyst. Say what happened, why it matters, and what to do now.
- **Every detection change comes with a test**, and a lab scenario when it covers a new attack.

### Add a lab scenario

Scenarios live in `engine/src/smallgrid/lab.py`. Each one is a function that adds attack traffic to a normal day of the lab plant, and a `Scenario` entry with a name, a description, the public incident it is inspired by, the detections it must raise and the time window to analyze. The lab builds real packets (correct checksums, valid DNP3 CRCs) with the helpers at the top of the file. See [Lab](/docs/engine/lab/).

### Add a remote access tool or a maker

Add the tool's domains to `REMOTE_ACCESS_DOMAINS` in `engine/src/smallgrid/netproto.py`, or a MAC prefix to `OUI_VENDORS` in `engine/src/smallgrid/inventory.py`, with a test. Cite where the domain or prefix comes from in the pull request.

## Website and docs

The site is in `website/`: [Astro](https://astro.build/) with a custom design, docs in Markdown under `src/content/docs`, and [Pagefind](https://pagefind.app/) for search. Requirements: Node.js 24 or newer.

```bash
cd website
npm ci
npm run dev       # http://localhost:4321/smallgrid/ (search needs a build)
npm run build     # builds to dist/ and indexes it with Pagefind
npm run preview   # serves dist/, search included
```

- **A docs page** is a Markdown file with a `title` and a `description`. Add it to `DOCS_NAV` in `src/lib/site.ts` with a sheet code to place it in the index, the sidebar and the pager.
- **Notes** use GitHub's syntax: `> [!NOTE]`, `> [!TIP]`, `> [!IMPORTANT]`, `> [!WARNING]`, `> [!CAUTION]`.
- **Links** start at the site root (`/docs/engine/cli/`); the base path is added at build time.
- **Lookup codes** (D3, T0855, port 502, `smallgrid analyze`, environment variables) are in `src/lib/catalog.ts`. Add one when you document something people will search for by name.
- **Lab data** on the home page and the example reports come from the real engine. Regenerate them after changing detections or explanations:

  ```bash
  uv run --project engine python website/scripts/lab_data.py
  ```

- **Screenshots** come from the real apps with demo data: `website/scripts/screens.sh` (needs Chrome or Chromium).
- Every claim about the world needs a public source. Every claim about the software must match the code.

## Submitting a change

1. Fork the repository and create a branch named after the change, such as `feat/dnp3-objects` or `docs/fix-capture-guide`.
2. Write commit messages in the [Conventional Commits](https://www.conventionalcommits.org/) format: `feat(engine): decode DNP3 object headers`, `fix(community): ...`, `docs(website): ...`.
3. Run the tests (and the lab, for engine changes) and build the site if you touched it.
4. Open a pull request that says what changed, why, and how you tested it.

By contributing, you agree that your contribution is licensed under the project's [MIT license](/docs/project/license/).
