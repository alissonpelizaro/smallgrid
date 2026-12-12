"""Command line: smallgrid learn | analyze | inventory | lab."""

from __future__ import annotations

import argparse
import sys

from . import __version__, analysis, lab, report
from .baseline import Baseline
from .config import load


def _learn(args: argparse.Namespace) -> int:
    result = analysis.learn(args.capture, load(args.config))
    result.baseline.save(args.output)
    b = result.baseline
    print(
        f"Learned {b.hours_learned:.1f} h from {result.capture.frames} frames: "
        f"{len(b.assets)} assets, {len(b.pairs)} connections, {len(b.writers)} write paths -> {args.output}"
    )
    if b.hours_learned < 24:
        print("Tip: learn from at least 24 h of traffic (a week is better) so unusual-hour checks can run.")
    return 0


def _analyze(args: argparse.Namespace) -> int:
    if (args.baseline is None) == (args.learn_hours is None):
        print("error: give --baseline FILE (from 'smallgrid learn') or --learn-hours N", file=sys.stderr)
        return 2
    baseline = Baseline.load(args.baseline) if args.baseline else None
    result = analysis.analyze(args.capture, load(args.config), baseline=baseline, learn_hours=args.learn_hours)
    print(report.text_summary(result))
    if args.html:
        report.write_html(result, args.html)
        print(f"HTML report: {args.html}")
    if args.json:
        report.write_json(result, args.json)
        print(f"JSON report: {args.json}")
    severities = {a.severity for a in result.alerts}
    return 1 if severities & {"critical", "high"} else 0


def _inventory(args: argparse.Namespace) -> int:
    result = analysis.learn(args.capture, load(args.config))
    assets = result.inventory.active_assets()
    print(f"{'IP':<16}{'ZONE':<6}{'MAKER (MAC)':<36}{'IDENTITY':<36}ROLE")
    for a in assets:
        roles = ", ".join(a.to_dict()["roles"]) or "-"
        identity = " ".join(a.device.get(k, "") for k in ("vendor", "product_code", "revision")).strip() or "-"
        print(f"{a.ip:<16}{a.zone:<6}{(a.vendor or '-')[:34]:<36}{identity[:34]:<36}{roles}")
    if args.csv:
        report.write_inventory_csv(result, args.csv)
        print(f"CSV: {args.csv}")
    return 0


def _lab(args: argparse.Namespace) -> int:
    scores = lab.run(args.outdir, seed=args.seed)
    print(f"{'SCENARIO':<26}{'INSPIRED BY':<46}{'EXPECTED':<16}{'FIRED':<16}RESULT")
    for s in scores:
        expected = " ".join(sorted(s.scenario.expected)) or "-"
        fired = " ".join(sorted(s.fired)) or "-"
        print(f"{s.scenario.name:<26}{s.scenario.inspired_by:<46}{expected:<16}{fired:<16}{'PASS' if s.passed else 'FAIL'}")
    passed = sum(s.passed for s in scores)
    print(f"\n{passed}/{len(scores)} scenarios match. Captures and HTML reports in {args.outdir}/")
    return 0 if passed == len(scores) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="smallgrid", description="Passive OT/IT network monitoring for small water systems."
    )
    parser.add_argument("--version", action="version", version=f"smallgrid {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("learn", help="learn normal behavior from captures and save a baseline")
    p.add_argument("capture", nargs="+", help="pcap or pcapng files, in time order")
    p.add_argument("-o", "--output", default="baseline.json")
    p.add_argument("--config", help="site configuration (TOML)")
    p.set_defaults(func=_learn)

    p = sub.add_parser("analyze", help="find unusual activity in captures")
    p.add_argument("capture", nargs="+", help="pcap or pcapng files, in time order")
    p.add_argument("--baseline", help="baseline JSON from 'smallgrid learn'")
    p.add_argument("--learn-hours", type=float, help="learn from the first N hours of the capture instead")
    p.add_argument("--config", help="site configuration (TOML)")
    p.add_argument("--html", help="write an HTML report")
    p.add_argument("--json", help="write a JSON report")
    p.set_defaults(func=_analyze)

    p = sub.add_parser("inventory", help="list the devices seen in captures")
    p.add_argument("capture", nargs="+")
    p.add_argument("--config", help="site configuration (TOML)")
    p.add_argument("--csv", help="write the inventory as CSV")
    p.set_defaults(func=_inventory)

    p = sub.add_parser("lab", help="generate the synthetic lab, run every scenario and print a scorecard")
    p.add_argument("outdir", nargs="?", default="lab-out")
    p.add_argument("--seed", type=int, default=7)
    p.set_defaults(func=_lab)

    args = parser.parse_args(argv)
    return args.func(args)
