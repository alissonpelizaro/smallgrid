"""Reports: terminal text, JSON, inventory CSV and a self-contained HTML page."""

from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path

from . import __version__
from .analysis import Result
from .detect import SEVERITY_ORDER, Alert
from .explain import CONTACTS, explain

COLORS = {"critical": "#b42318", "high": "#c4320a", "medium": "#b54708", "low": "#475467"}


def _time(ts: float | None, tz) -> str:
    return datetime.fromtimestamp(ts, tz).strftime("%Y-%m-%d %H:%M:%S %Z") if ts else "-"


def alert_dict(a: Alert, tz) -> dict:
    e = explain(a)
    technique = a.technique
    return {
        "detection": a.detection,
        "variant": a.variant,
        "severity": a.severity,
        "title": a.title,
        "src": a.src,
        "dst": a.dst,
        "first_seen": _time(a.ts, tz),
        "last_seen": _time(a.last_ts, tz),
        "count": a.count,
        "technique": {"id": technique[0], "name": technique[1]} if technique else None,
        "what": e.what,
        "why": e.why,
        "steps": e.steps,
        "facts": a.facts,
    }


def to_dict(r: Result) -> dict:
    tz = r.inventory.config.tz
    return {
        "smallgrid": __version__,
        "capture": {
            "files": r.capture.paths,
            "frames": r.capture.frames,
            "decoded": r.capture.decoded,
            "start": _time(r.capture.first_ts, tz),
            "end": _time(r.capture.last_ts, tz),
        },
        "baseline_hours": round(r.baseline.hours_learned, 2),
        "summary": dict(Counter(a.severity for a in r.alerts)),
        "alerts": [alert_dict(a, tz) for a in r.alerts],
        "inventory": [a.to_dict() for a in r.inventory.active_assets()],
        "notes": r.notes,
    }


def write_json(r: Result, path: str | Path) -> None:
    Path(path).write_text(json.dumps(to_dict(r), indent=2))


def write_inventory_csv(r: Result, path: str | Path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "mac", "vendor", "zone", "roles", "protocols", "serves", "device", "peers", "external_peers"])
        for a in r.inventory.active_assets():
            d = a.to_dict()
            w.writerow([
                d["ip"], d["mac"], d["vendor"], d["zone"], "; ".join(d["roles"]), "; ".join(d["protocols"]),
                "; ".join(d["serves"]), "; ".join(f"{k}={v}" for k, v in d["device"].items()),
                len(d["peers"]), len(d["external_peers"]),
            ])  # fmt: skip


def text_summary(r: Result) -> str:
    tz = r.inventory.config.tz
    cap = r.capture
    lines = [
        f"Capture: {cap.frames} frames, {_time(cap.first_ts, tz)} -> {_time(cap.last_ts, tz)}",
        f"Baseline: {r.baseline.hours_learned:.1f} h learned, {len(r.baseline.assets)} known assets",
        f"Assets seen: {len(r.inventory.active_assets())}",
    ]
    if not r.alerts:
        lines.append("No alerts.")
    counts = Counter(a.severity for a in r.alerts)
    if counts:
        lines.append("Alerts: " + ", ".join(f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts[s]))
    for a in r.alerts:
        times = f" (x{a.count})" if a.count > 1 else ""
        arrow = f"{a.src} -> {a.dst}" if a.dst else a.src
        lines.append(f"  [{a.severity.upper():8}] {a.detection} {a.title}: {arrow}{times}")
        lines.append(f"             {explain(a).what}")
    lines.extend(f"Note: {n}" for n in r.notes)
    return "\n".join(lines)


def write_html(r: Result, path: str | Path) -> None:
    data = to_dict(r)
    cap = data["capture"]
    counts = data["summary"]
    badges = "".join(
        f'<span class="badge" style="background:{COLORS[s]}">{counts[s]} {s}</span>' for s in SEVERITY_ORDER if counts.get(s)
    ) or '<span class="badge ok">No alerts</span>'

    alerts_html = []
    for a in data["alerts"]:
        technique = ""
        if a["technique"]:
            tid = escape(a["technique"]["id"])
            technique = (
                f' · MITRE ATT&amp;CK for ICS <a href="https://attack.mitre.org/techniques/{tid}/">'
                f'{tid} {escape(a["technique"]["name"])}</a>'
            )
        steps = "".join(f"<li>{escape(s)}</li>" for s in a["steps"])
        repeat = f" · seen {a['count']} times, last {escape(a['last_seen'])}" if a["count"] > 1 else ""
        alerts_html.append(f"""
<article class="alert" style="border-left-color:{COLORS[a['severity']]}">
  <header><span class="sev" style="color:{COLORS[a['severity']]}">{escape(a['severity'].upper())}</span>
  <h3>{escape(a['title'])}</h3></header>
  <p class="what">{escape(a['what'])}</p>
  <p class="why"><strong>Why it matters:</strong> {escape(a['why'])}</p>
  <p><strong>What to do now:</strong></p><ol>{steps}</ol>
  <p class="meta">{escape(a['detection'])} · {escape(a['first_seen'])}{repeat}{technique}</p>
</article>""")

    rows = []
    for asset in data["inventory"]:
        device = ", ".join(f"{k}: {v}" for k, v in asset["device"].items())
        rows.append(
            "<tr>" + "".join(
                f"<td>{escape(str(v))}</td>"
                for v in (
                    asset["ip"], asset["mac"], asset["vendor"], asset["zone"], ", ".join(asset["roles"]),
                    ", ".join(asset["serves"]), device, len(asset["peers"]), len(asset["external_peers"]),
                )
            ) + "</tr>"
        )  # fmt: skip

    contacts = "".join(f"<li><strong>{escape(n)}:</strong> {escape(c)}</li>" for n, c in CONTACTS)
    notes = "".join(f"<li>{escape(n)}</li>" for n in data["notes"])
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SmallGrid report</title>
<style>
body{{font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#101828;max-width:960px;margin:0 auto;padding:24px}}
h1{{font-size:24px;margin:0 0 4px}} h2{{font-size:20px;margin:32px 0 12px}} h3{{font-size:18px;margin:0}}
.sub{{color:#475467;margin:0 0 16px}} .badge{{display:inline-block;color:#fff;border-radius:12px;padding:2px 10px;margin-right:6px;font-size:14px}}
.badge.ok{{background:#067647}} .alert{{border:1px solid #eaecf0;border-left:6px solid;border-radius:8px;padding:16px;margin:12px 0}}
.alert header{{display:flex;gap:12px;align-items:baseline}} .sev{{font-weight:700;font-size:14px}}
.what{{font-size:17px}} .why{{color:#344054}} .meta{{color:#667085;font-size:13px}}
table{{border-collapse:collapse;width:100%;font-size:14px}} th,td{{border-bottom:1px solid #eaecf0;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f9fafb}} .contacts{{background:#f9fafb;border-radius:8px;padding:12px 16px}}
</style></head><body>
<h1>SmallGrid network report</h1>
<p class="sub">{escape(cap['start'])} to {escape(cap['end'])} · {cap['frames']} packets · baseline {data['baseline_hours']} h · SmallGrid {escape(data['smallgrid'])}</p>
<p>{badges}</p>
<h2>Alerts</h2>
{''.join(alerts_html) or '<p>Nothing unusual compared with the learning period.</p>'}
<h2>If you think you are under attack</h2>
<ul class="contacts">{contacts}</ul>
<h2>Devices seen ({len(data['inventory'])})</h2>
<table><thead><tr><th>IP</th><th>MAC</th><th>Maker</th><th>Zone</th><th>Role</th><th>Serves</th><th>Identity</th><th>Peers</th><th>Internet peers</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
{f'<h2>Notes</h2><ul>{notes}</ul>' if notes else ''}
<p class="meta">SmallGrid only listens to network traffic. It never sends anything to your equipment.</p>
</body></html>"""
    Path(path).write_text(page)
