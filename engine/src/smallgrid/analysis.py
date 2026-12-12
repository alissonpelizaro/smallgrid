"""Glue: capture files -> events -> inventory, baseline, alerts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .baseline import Baseline, Learner
from .config import Config
from .detect import Alert, Detector
from .events import Capture
from .inventory import Inventory


@dataclass
class Result:
    capture: Capture
    inventory: Inventory
    baseline: Baseline
    alerts: list[Alert] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def learn(paths: Iterable[str], config: Config) -> Result:
    capture = Capture(paths)
    inventory = Inventory(config)
    learner = Learner(config, inventory)
    for ev in capture:
        inventory.observe(ev)
        learner.observe(ev)
    return Result(capture, inventory, learner.finish())


def analyze(
    paths: Iterable[str],
    config: Config,
    baseline: Baseline | None = None,
    learn_hours: float | None = None,
) -> Result:
    """Detect against a saved baseline, or learn from the first `learn_hours` of the capture itself."""
    if (baseline is None) == (learn_hours is None):
        raise ValueError("give either a baseline or learn_hours")
    capture = Capture(paths)
    inventory = Inventory(config)
    learner = Learner(config, inventory) if baseline is None else None
    detector = Detector(baseline, config, inventory) if baseline else None
    learn_until = None

    for ev in capture:
        inventory.observe(ev)
        if learner:
            learn_until = learn_until or ev.ts + learn_hours * 3600
            if ev.ts < learn_until:
                learner.observe(ev)
                continue
            baseline = learner.finish()
            detector = Detector(baseline, config, inventory)
            learner = None
        detector.process(ev)

    if detector is None:  # the capture ended inside the learning window
        baseline = learner.finish()
        return Result(capture, inventory, baseline, notes=["The capture ended during the learning period: no detection ran."])
    return Result(capture, inventory, baseline, detector.alerts, detector.notes)
