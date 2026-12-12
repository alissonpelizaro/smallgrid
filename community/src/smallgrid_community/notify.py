"""Monthly re-check: look again at every verified address and email the utility about anything new."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Callable

from .db import Store
from .exposure import Kev, ProviderError, as_dicts, classify, new_findings
from .settings import Settings

Mailer = Callable[[str, str, str], None]  # (to, subject, body)


def smtp_mailer(settings: Settings) -> Mailer:
    def send(to: str, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = settings.smtp_from, to, subject
        msg.set_content(body)
        if not settings.smtp_host:
            print(f"--- email (SMTP_HOST not set) ---\n{msg}")
            return
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30) as smtp:
            smtp.starttls()
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)

    return send


def recheck(settings: Settings, store: Store, provider, kev: Kev, mailer: Mailer) -> dict:
    stats = {"utilities": 0, "addresses": 0, "emails": 0, "errors": 0}
    for org in store.orgs_with_email():
        stats["utilities"] += 1
        previous = store.latest_by_ip(org.token)
        fresh: list[tuple[str, dict]] = []
        for ip in org.ips:
            stats["addresses"] += 1
            try:
                findings = as_dicts(classify(provider.lookup(ip), kev.entries))
            except ProviderError as e:
                store.add_check(org.token, ip, provider.name, [], error=str(e))
                stats["errors"] += 1
                continue
            store.add_check(org.token, ip, provider.name, findings)
            old = previous[ip].findings if ip in previous else []
            fresh += [(ip, f) for f in new_findings(findings, old)]
        if fresh:
            mailer(org.email, f"SmallGrid: new internet exposure at {org.name}", _body(settings, org, fresh))
            stats["emails"] += 1
    return stats


def _body(settings: Settings, org, fresh: list[tuple[str, dict]]) -> str:
    lines = [
        f"Hello {org.name},",
        "",
        "Our monthly check found something new that the internet can see at your address:",
        "",
    ]
    for ip, f in fresh:
        lines += [f"- [{f['severity'].upper()}] {f['title']} ({ip})", f"  What to do: {f['fix']}", ""]
    lines += [
        f"See the details: {settings.base_url}/a/{org.token}/exposure",
        "",
        "If you think you are under attack, call CISA at 1-888-282-0870 (24/7) or email report@cisa.gov.",
        "",
        "You get this email because you turned on monthly checks in SmallGrid Community.",
        f"To stop them, remove your email in Settings: {settings.base_url}/a/{org.token}/settings",
    ]
    return "\n".join(lines)
