"""Regenerate the lab data shown on the website from the real engine.

Runs the synthetic lab, then writes:
- src/data/lab.json: every scenario with the alerts the engine raised (used by the incident replay);
- public/examples/lab/*.html: the HTML reports an operator would receive.

Run from the repository root:  uv run --project engine python website/scripts/lab_data.py
"""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from smallgrid import __version__, analysis, lab, report
from smallgrid.baseline import Baseline
from smallgrid.config import load

SITE = Path(__file__).resolve().parent.parent


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        scores = lab.run(out)
        config = load(out / "site.toml")
        baseline = Baseline.load(out / "baseline.json")
        examples = SITE / "public" / "examples" / "lab"
        examples.mkdir(parents=True, exist_ok=True)
        scenarios = []
        for score in scores:
            sc = score.scenario
            result = analysis.analyze([str(out / f"{sc.name}.pcap")], config, baseline=baseline)
            alerts = [report.alert_dict(a, config.tz) for a in result.alerts]
            scenarios.append({
                "name": sc.name,
                "description": sc.description,
                "inspired_by": sc.inspired_by,
                "expected": sorted(sc.expected),
                "fired": sorted(score.fired),
                "passed": score.passed,
                "alerts": [
                    {k: a[k] for k in ("detection", "severity", "title", "what", "why", "steps", "technique", "count")}
                    for a in alerts
                ],
            })  # fmt: skip
            shutil.copy(out / f"{sc.name}.html", examples / f"{sc.name}.html")
    data = {"engine": __version__, "baseline_hours": round(baseline.hours_learned, 1), "scenarios": scenarios}
    target = SITE / "src" / "data" / "lab.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=1) + "\n")
    print(f"{len(scenarios)} scenarios -> {target.relative_to(SITE)}, reports -> {examples.relative_to(SITE)}")


if __name__ == "__main__":
    main()
