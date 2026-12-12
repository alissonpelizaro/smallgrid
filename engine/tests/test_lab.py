import json

import pytest

from smallgrid import analysis, lab, report
from smallgrid.baseline import Baseline
from smallgrid.cli import main
from smallgrid.config import load


@pytest.fixture(scope="module")
def lab_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("lab")
    scores = lab.run(out, reports=False)
    return out, scores


@pytest.mark.parametrize("name", [s.name for s in lab.SCENARIOS])
def test_scenario_fires_exactly_the_expected_detections(lab_dir, name):
    _, scores = lab_dir
    [score] = [s for s in scores if s.scenario.name == name]
    assert score.fired == score.scenario.expected


def _analyze(lab_dir, name):
    out, _ = lab_dir
    return analysis.analyze([str(out / f"{name}.pcap")], load(out / "site.toml"), baseline=Baseline.load(out / "baseline.json"))


def test_baseline_learned_the_plant(lab_dir):
    out, _ = lab_dir
    b = Baseline.load(out / "baseline.json")
    assert b.hours_learned > 71
    assert b.writers == {"10.10.0.10>10.10.0.20/modbus", "10.10.0.10>10.10.0.30/dnp3"}
    lo, hi, n = b.write_ranges["10.10.0.20|1|10"]
    assert 140 <= lo <= hi <= 160 and n == 15
    assert b.write_hours["10.10.0.10>10.10.0.20"] == [8, 10, 12, 14, 16]
    assert b.is_ot("10.10.0.20") and not b.is_ot("10.10.1.50")


def test_alert_facts_are_specific(lab_dir):
    s1 = {a.detection: a for a in _analyze(lab_dir, "s1_remote_setpoint").alerts}
    assert s1["D3"].variant == "limit" and s1["D3"].facts["value"] == 11100
    assert s1["D6"].facts["tool"] == "TeamViewer" and s1["D6"].count == 2

    s4 = {a.detection: a for a in _analyze(lab_dir, "s4_it_lateral").alerts}
    assert s4["D7"].facts["targets"] == 39

    s7 = {(a.detection, a.variant): a for a in _analyze(lab_dir, "s7_program_restart").alerts}
    assert s7[("D5", "restart")].severity == "critical"


def test_inventory_identity_and_roles(lab_dir):
    result = _analyze(lab_dir, "s6_rogue_device_scan")
    pi = result.inventory.get("10.10.0.99")
    plc = result.inventory.get("10.10.0.20")
    assert pi.vendor == "Raspberry Pi" and "identify" in pi.roles and "modbus-client" not in pi.roles
    assert plc.device["product_code"] == "BMX P34 2020"
    assert "modbus/502/tcp" in plc.serves


def test_learning_from_the_same_capture(lab_dir):
    out, _ = lab_dir
    result = analysis.analyze(
        [str(out / "baseline.pcap"), str(out / "s1_remote_setpoint.pcap")], load(out / "site.toml"), learn_hours=72
    )
    assert {a.detection for a in result.alerts} == {"D3", "D6", "D8"}


def test_reports(lab_dir, tmp_path):
    result = _analyze(lab_dir, "s3_remote_hmi_overflow")
    report.write_html(result, tmp_path / "r.html")
    report.write_json(result, tmp_path / "r.json")
    report.write_inventory_csv(result, tmp_path / "r.csv")
    html = (tmp_path / "r.html").read_text()
    assert "What to do now" in html and "T0883" in html and "<script" not in html
    data = json.loads((tmp_path / "r.json").read_text())
    assert data["summary"]["critical"] >= 1 and all(a["steps"] for a in data["alerts"])
    assert "10.10.0.20" in (tmp_path / "r.csv").read_text()


def test_short_baseline_disables_hour_check(lab_dir):
    out, _ = lab_dir
    result = analysis.analyze([str(out / "s8_offhours_write.pcap")], load(out / "site.toml"), learn_hours=0.5)
    assert any("D4" in n for n in result.notes)
    assert "D4" not in {a.detection for a in result.alerts}


def test_cli(lab_dir, tmp_path, capsys):
    out, _ = lab_dir
    assert main(["analyze", str(out / "normal.pcap")]) == 2
    code = main([
        "analyze", str(out / "s2_internet_plc_write.pcap"), "--baseline", str(out / "baseline.json"),
        "--config", str(out / "site.toml"), "--html", str(tmp_path / "s2.html"),
    ])  # fmt: skip
    assert code == 1 and (tmp_path / "s2.html").exists()
    assert "CRITICAL" in capsys.readouterr().out
    assert main(["learn", str(out / "baseline.pcap"), "-o", str(tmp_path / "b.json")]) == 0
    assert main(["inventory", str(out / "baseline.pcap"), "--csv", str(tmp_path / "inv.csv")]) == 0
