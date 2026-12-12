---
title: Get started
description: Pick the path that fits your utility, install SmallGrid from source and see it work in a few minutes.
---

SmallGrid has two parts. You can use either one alone.

| If you… | Start with | You need |
| --- | --- | --- |
| Run or manage a small utility and want to know where you stand | [Community self-check](/docs/community/self-check/) | A web browser and about an hour |
| Can get a copy of your control network traffic | [Engine](/docs/engine/usage/) | A capture file and a computer with Python |
| Want to see what SmallGrid does before touching your network | [The lab](/docs/engine/lab/) | A computer with Python, two minutes |

> [!NOTE]
> SmallGrid v0.1 is early software. The engine works on capture files today; a live sensor is on the [roadmap](/docs/project/roadmap/). There is no public hosted copy of the self-check yet, so you run it yourself or ask whoever supports your utility to host it.

## Requirements

- **Python 3.11 or newer.** The engine uses only the standard library.
- **[uv](https://docs.astral.sh/uv/)** to install and run (recommended). Plain `pip` works too.
- **git**, or download the source as a ZIP from GitHub.
- Linux, macOS or Windows. Commands below are for a Unix shell; on Windows, use PowerShell and adjust paths.

Install uv if you do not have it:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

## Get the code

```bash
git clone https://github.com/alissonpelizaro/smallgrid.git
cd smallgrid
```

The repository holds both parts:

```text
smallgrid/
├── engine/      passive network monitoring (Python package "smallgrid")
├── community/   the self-check web app (Python package "smallgrid-community")
└── website/     this site
```

SmallGrid is not on PyPI yet; install it from source as shown here.

## Try the engine on the lab

The lab builds a small synthetic water plant, replays eight attacks modeled on public incidents and checks that each one raises exactly the expected detections.

```bash
cd engine
uv sync
uv run smallgrid lab
```

You should see a scorecard ending in `9/9 scenarios match`. Open `lab-out/s1_remote_setpoint.html` in a browser to read the report an operator would get. The same reports are online: [example report](/examples/lab/s1_remote_setpoint.html).

Without uv:

```bash
cd engine
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
smallgrid lab
```

## Try the self-check

```bash
cd community
uv sync
SMALLGRID_EXPOSURE_PROVIDER=demo uv run smallgrid-community serve
```

Open <http://127.0.0.1:8000>, enter a few details about a (real or made-up) utility, and you get a private link to your self-check. The `demo` provider returns sample internet exposure data, so you can see the exposure report without looking up a real address.

## Next steps

1. **Utilities:** read [Self-check and documents](/docs/community/self-check/), then the [exposure check](/docs/community/exposure/).
2. **Monitoring your own network:** [capture traffic safely](/docs/engine/capture/), then follow the [usage guide](/docs/engine/usage/).
3. **Hosting the self-check for others** (a state association, a circuit rider, a managed service provider): [self-hosting](/docs/community/self-hosting/).
4. **Understanding the alerts:** [detections](/docs/engine/detections/).
