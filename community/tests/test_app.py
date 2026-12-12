import json
import re

import pytest
from fastapi.testclient import TestClient

from smallgrid_community import actions, exposure
from smallgrid_community.app import create_app
from smallgrid_community.db import Store
from smallgrid_community.exposure import DEMO_KEV, HostData, Kev, ProviderError, StaticProvider
from smallgrid_community.notify import recheck
from smallgrid_community.settings import Settings

PLANT_IP = "8.8.4.4"
CLEAN_IP = "1.0.0.1"
EXPOSED = HostData(ports=[80, 502, 5900], cves=["CVE-2023-6448", "CVE-2020-0001"], tags=["ics"])


class FlakyProvider(StaticProvider):
    fail = False

    def lookup(self, ip):
        if self.fail:
            raise ProviderError("lookup failed: timeout")
        return super().lookup(ip)


@pytest.fixture
def env(tmp_path):
    settings = Settings(db_path=tmp_path / "c.db", data_dir=tmp_path, trusted_proxy_hops=1, check_cooldown=0)
    store = Store(settings.db_path)
    provider = FlakyProvider({PLANT_IP: EXPOSED})
    kev = Kev(tmp_path, DEMO_KEV)
    client = TestClient(create_app(settings, store, provider, kev), follow_redirects=False)
    return settings, store, provider, kev, client


def _start(client, **profile) -> str:
    data = {"name": "Springfield Water", "state": "IL", "population": "2,400", "has_scada": "yes",
            "remote_access": "yes", "manual_hours": "lt8", **profile}  # fmt: skip
    r = client.post("/start", data=data)
    assert r.status_code == 303
    return re.match(r"/a/([\w-]+)$", r.headers["location"]).group(1)


def test_landing_and_security_headers(env):
    *_, client = env
    r = client.get("/")
    assert r.status_code == 200 and "Start my check" in r.text
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_start_creates_a_private_link(env):
    _, store, *_, client = env
    token = _start(client)
    org = store.get(token)
    assert len(token) >= 22
    assert org.profile["population"] == 2400 and org.profile["state"] == "IL"
    r = client.get(f"/a/{token}")
    assert r.status_code == 200 and "Springfield Water" in r.text
    assert r.headers["cache-control"] == "no-store" and "noindex" in r.headers["x-robots-tag"]


def test_unknown_link_is_404(env):
    *_, client = env
    r = client.get("/a/not-a-real-token")
    assert r.status_code == 404 and "Page not found" in r.text


def test_assessment_saves_answers_and_ranks_priorities(env):
    _, store, *_, client = env
    token = _start(client)
    r = client.post(f"/a/{token}/assess/1", data={"exposure-direct": "no", "exposure-vpn": "yes", "exposure-off": "bogus"})
    assert r.headers["location"] == f"/a/{token}/assess/2"
    client.post(f"/a/{token}/assess/3", data={"pw-default": "unsure", "pw-individual": "yes", "pw-mfa": "yes"})
    org = store.get(token)
    assert org.answers == {"exposure-direct": "no", "exposure-vpn": "yes", "pw-default": "unsure",
                           "pw-individual": "yes", "pw-mfa": "yes"}  # fmt: skip
    a1, a3 = actions.ACTION_BY_NUMBER[1], actions.ACTION_BY_NUMBER[3]
    assert actions.action_status(a1, org.profile, org.answers) == "partial"
    assert actions.action_status(a3, org.profile, org.answers) == "partial"
    top = actions.priorities(org.profile, org.answers)
    assert [q.id for _, q, _ in top] == ["exposure-direct", "pw-default"]
    page = client.get(f"/a/{token}/assess/1").text
    assert "What to do:" in page
    assert client.post(f"/a/{token}/assess/8", data={}).headers["location"] == f"/a/{token}"


def test_rra_question_only_for_larger_systems():
    a2 = actions.ACTION_BY_NUMBER[2]
    assert "assess-rra" not in [q.id for q in a2.applicable({"population": 900})]
    assert "assess-rra" in [q.id for q in a2.applicable({"population": 12000})]


def test_exposure_check_from_the_plant(env):
    _, store, *_, client = env
    token = _start(client)
    page = client.get(f"/a/{token}/exposure", headers={"X-Forwarded-For": PLANT_IP})
    assert PLANT_IP in page.text and "Check this address" in page.text

    r = client.post(f"/a/{token}/exposure", headers={"X-Forwarded-For": PLANT_IP})
    assert r.headers["location"] == f"/a/{token}/exposure"
    assert store.get(token).ips == [PLANT_IP]
    [check] = store.checks(token)
    keys = {f["key"]: f["severity"] for f in check.findings}
    assert keys["port:502"] == "critical" and keys["tag:ics"] == "critical"
    assert keys["port:5900"] == "high" and keys["kev:CVE-2023-6448"] == "high"
    assert keys["cves:other"] == "medium" and keys["port:80"] == "medium"

    dash = client.get(f"/a/{token}").text
    assert "urgent finding" in dash
    results = client.get(f"/a/{token}/exposure", headers={"X-Forwarded-For": CLEAN_IP}).text
    assert "Industrial control protocol open to the internet" in results


def test_exposure_check_refuses_other_and_private_addresses(env):
    _, store, *_, client = env
    token = _start(client)
    r = client.post(f"/a/{token}/exposure", data={"ip": PLANT_IP}, headers={"X-Forwarded-For": CLEAN_IP})
    assert r.headers["location"].endswith("notice=foreign")
    r = client.post(f"/a/{token}/exposure", headers={"X-Forwarded-For": "192.168.1.20"})
    assert r.headers["location"].endswith("notice=private")
    assert store.checks(token) == []


def test_cooldown_and_provider_failure(env):
    settings, store, provider, _, client = env
    token = _start(client)
    provider.fail = True
    r = client.post(f"/a/{token}/exposure", headers={"X-Forwarded-For": CLEAN_IP})
    assert r.headers["location"].endswith("notice=failed")
    assert store.checks(token)[0].error
    settings.check_cooldown = 3600
    provider.fail = False
    r = client.post(f"/a/{token}/exposure", headers={"X-Forwarded-For": CLEAN_IP})
    assert r.headers["location"].endswith("notice=wait")


def test_clean_address(env):
    _, store, *_, client = env
    token = _start(client)
    client.post(f"/a/{token}/exposure", headers={"X-Forwarded-For": CLEAN_IP})
    [check] = store.checks(token)
    assert [f["key"] for f in check.findings] == ["none"]
    assert "No urgent findings" in client.get(f"/a/{token}").text


def test_documents_use_contacts_and_profile(env):
    *_, client = env
    token = _start(client)
    client.post(f"/a/{token}/contacts", data={"lead": "Pat Jones 555-0100", "integrator": "Acme Controls 555-0199"})
    plan = client.get(f"/a/{token}/plan").text
    assert "Pat Jones 555-0100" in plan and "Acme Controls" in plan and "This is short" in plan
    assert "1-888-282-0870" in plan

    tabletop = client.get(f"/a/{token}/tabletop").text
    assert "Someone else is moving the mouse" in tabletop  # SCADA + remote access
    other = client.get(f"/a/{token}/tabletop?scenario=ransomware-office").text
    assert "Ransomware locks the office computers" in other

    report = client.get(f"/a/{token}/report").text
    assert "Cybersecurity status" in report and "2,400" in report


def test_no_scada_gets_it_scenario(env):
    *_, client = env
    token = _start(client, has_scada="no")
    page = client.get(f"/a/{token}/tabletop?scenario=remote-takeover").text
    assert "Ransomware locks the office computers" in page


def test_settings_and_delete(env):
    _, store, *_, client = env
    token = _start(client)
    client.post(f"/a/{token}/settings", data={"name": "New Name", "state": "OR", "email": "ops@example.org"})
    org = store.get(token)
    assert org.email == "ops@example.org" and org.profile["name"] == "New Name"
    client.post(f"/a/{token}/settings", data={"email": "not an email"})
    assert store.get(token).email == ""
    r = client.post(f"/a/{token}/delete")
    assert r.status_code == 200 and store.get(token) is None
    assert client.get(f"/a/{token}").status_code == 404


def test_user_input_is_escaped(env):
    *_, client = env
    token = _start(client, name="<script>alert(1)</script>")
    page = client.get(f"/a/{token}").text
    assert "<script>alert(1)" not in page and "&lt;script&gt;" in page


def test_monthly_recheck_emails_only_new_findings(env):
    settings, store, provider, kev, client = env
    token = _start(client)
    client.post(f"/a/{token}/settings", data={"email": "ops@example.org"})
    client.post(f"/a/{token}/exposure", headers={"X-Forwarded-For": CLEAN_IP})
    sent = []
    mailer = lambda to, subject, body: sent.append((to, subject, body))  # noqa: E731

    assert recheck(settings, store, provider, kev, mailer)["emails"] == 0  # still clean

    provider.hosts[CLEAN_IP] = HostData(ports=[3389])
    stats = recheck(settings, store, provider, kev, mailer)
    assert stats["emails"] == 1
    to, subject, body = sent[0]
    assert to == "ops@example.org" and "Remote Desktop" in body and f"/a/{token}/exposure" in body

    assert recheck(settings, store, provider, kev, mailer)["emails"] == 0  # nothing new since last month
    assert len(sent) == 1


def test_kev_cache(tmp_path):
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-0001", "vulnerabilityName": "X"}]}))
    assert "CVE-2024-0001" in Kev(tmp_path).entries


def test_internetdb_parsing(monkeypatch):
    payload = {"ip": "8.8.4.4", "ports": [502, 80], "vulns": ["CVE-2023-6448"], "tags": ["ics"], "cpes": []}
    monkeypatch.setattr(exposure, "_get_json", lambda url, timeout=10.0: payload if "8.8.4.4" in url else None)
    host = exposure.InternetDB().lookup("8.8.4.4")
    assert host.ports == [80, 502] and host.tags == ["ics"]
    assert exposure.InternetDB().lookup("1.0.0.1") == HostData()


def test_client_ip_uses_trusted_hops_only(tmp_path):
    from starlette.requests import Request

    from smallgrid_community.app import client_ip

    scope = {"type": "http", "headers": [(b"x-forwarded-for", b"6.6.6.6, 8.8.4.4")], "client": ("10.0.0.5", 1)}
    assert client_ip(Request(scope), 0) == "10.0.0.5"  # untrusted header ignored
    assert client_ip(Request(scope), 1) == "8.8.4.4"  # the address our own proxy appended
