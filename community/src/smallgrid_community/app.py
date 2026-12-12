"""SmallGrid Community web app: no hardware, no account. Each utility gets a private link."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__, actions, documents
from .db import Org, Store
from .exposure import (
    DEMO_HOST,
    DEMO_KEV,
    SEVERITY_ORDER,
    InternetDB,
    Kev,
    ProviderError,
    ShodanHost,
    StaticProvider,
    as_dicts,
    classify,
    is_public,
)
from .settings import Settings

HERE = Path(__file__).parent
CSP = "default-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
NOTICES = {
    "private": "We see a private network address, so there is nothing to look up. Open this page from a computer "
    "at the plant that uses the plant's normal internet connection (not a phone on cellular data).",
    "wait": "A check ran a few minutes ago. Please wait a little before checking again.",
    "foreign": "You can only check addresses you visited this page from.",
    "failed": "The lookup service did not answer. Please try again later.",
    "disabled": "The exposure check is turned off on this server.",
    "saved": "Saved.",
}


def make_provider(settings: Settings):
    match settings.exposure_provider:
        case "internetdb":
            return InternetDB()
        case "shodan":
            return ShodanHost(settings.shodan_api_key)
        case "demo":
            return StaticProvider({}, DEMO_HOST)
    return None


def client_ip(request: Request, trusted_hops: int) -> str:
    """The address the request came from. Behind N trusted proxies, the Nth entry from the right of X-Forwarded-For."""
    if trusted_hops > 0:
        hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
        if len(hops) >= trusted_hops:
            return hops[-trusted_hops]
    return request.client.host if request.client else ""


def exposure_summary(store: Store, org: Org) -> dict:
    latest = store.latest_by_ip(org.token)
    findings = [f for c in latest.values() for f in c.findings]
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    return {
        "checked": bool(latest),
        "latest": latest,
        "findings": sorted(findings, key=lambda f: SEVERITY_ORDER[f["severity"]]),
        "counts": counts,
        "urgent": counts["critical"] + counts["high"],
    }


def create_app(
    settings: Settings | None = None,
    store: Store | None = None,
    provider=None,
    kev: Kev | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    store = store or Store(settings.db_path)
    provider = provider if provider is not None else make_provider(settings)
    kev = kev or Kev(settings.data_dir, DEMO_KEV if settings.demo else None)

    app = FastAPI(title="SmallGrid Community", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(
        A=actions,
        D=documents,
        version=__version__,
        status_of=actions.action_status,
        cisa=documents.CISA_CONTACT,
    )
    templates.env.filters["date"] = lambda ts: datetime.fromtimestamp(ts, timezone.utc).strftime("%b %d, %Y")

    def render(request: Request, name: str, status_code: int = 200, **context) -> HTMLResponse:
        return templates.TemplateResponse(request, name, context, status_code=status_code)

    def get_org(token: str) -> Org:
        org = store.get(token)
        if org is None:
            raise HTTPException(404)
        return org

    def back(org: Org, page: str = "", notice: str = "") -> RedirectResponse:
        url = f"/a/{org.token}" + (f"/{page}" if page else "") + (f"?notice={notice}" if notice else "")
        return RedirectResponse(url, status_code=303)

    def notice_of(request: Request) -> str:
        return NOTICES.get(request.query_params.get("notice", ""), "")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["Referrer-Policy"] = "no-referrer"  # private links must never leak to other sites
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path.startswith("/a/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Robots-Tag"] = "noindex, nofollow"
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        return render(request, "error.html", status_code=exc.status_code, code=exc.status_code)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    @app.get("/", response_class=HTMLResponse)
    def landing(request: Request):
        return render(request, "landing.html")

    def read_profile(form) -> dict:
        population = "".join(ch for ch in str(form.get("population", "")) if ch.isdigit())[:9]
        return {
            "name": str(form.get("name", "")).strip()[:120],
            "state": form.get("state") if form.get("state") in actions.STATES else "",
            "population": int(population) if population else 0,
            "system_type": form.get("system_type") if form.get("system_type") in actions.SYSTEM_TYPES else "",
            "has_scada": form.get("has_scada") if form.get("has_scada") in actions.YES_NO else "unsure",
            "remote_access": form.get("remote_access") if form.get("remote_access") in actions.YES_NO else "unsure",
            "manual_hours": form.get("manual_hours") if form.get("manual_hours") in actions.MANUAL_HOURS else "unsure",
        }

    @app.post("/start")
    async def start(request: Request):
        org = store.create(read_profile(await request.form()))
        return back(org)

    @app.get("/a/{token}", response_class=HTMLResponse)
    def dashboard(request: Request, token: str):
        org = get_org(token)
        done, total = actions.progress(org.profile, org.answers)
        return render(
            request, "dashboard.html", org=org, done=done, total=total, exposure=exposure_summary(store, org),
            priorities=actions.priorities(org.profile, org.answers), notice=notice_of(request),
        )  # fmt: skip

    @app.get("/a/{token}/assess/{number}", response_class=HTMLResponse)
    def assess_page(request: Request, token: str, number: int):
        org = get_org(token)
        action = actions.ACTION_BY_NUMBER.get(number) or _not_found()
        return render(request, "assess.html", org=org, action=action, questions=action.applicable(org.profile))

    @app.post("/a/{token}/assess/{number}")
    async def assess_save(request: Request, token: str, number: int):
        org = get_org(token)
        action = actions.ACTION_BY_NUMBER.get(number) or _not_found()
        form = await request.form()
        for q in action.applicable(org.profile):
            if form.get(q.id) in actions.ANSWERS:
                org.answers[q.id] = form.get(q.id)
        store.save(org)
        return back(org, f"assess/{number + 1}" if number < len(actions.ACTIONS) else "")

    @app.get("/a/{token}/exposure", response_class=HTMLResponse)
    def exposure_page(request: Request, token: str):
        org = get_org(token)
        seen = client_ip(request, settings.trusted_proxy_hops)
        return render(
            request, "exposure.html", org=org, seen=seen, seen_public=is_public(seen) or settings.demo,
            exposure=exposure_summary(store, org), history=store.checks(org.token, limit=10),
            enabled=provider is not None, notice=notice_of(request), source=getattr(provider, "name", ""),
        )  # fmt: skip

    @app.post("/a/{token}/exposure")
    def exposure_check(request: Request, token: str, ip: str = Form("")):
        org = get_org(token)
        if provider is None:
            return back(org, "exposure", "disabled")
        seen = client_ip(request, settings.trusted_proxy_hops)
        target = ip.strip() or seen
        if target != seen and target not in org.ips:
            return back(org, "exposure", "foreign")
        if not (is_public(target) or settings.demo):
            return back(org, "exposure", "private")
        recent = store.checks(org.token, limit=1)
        if recent and time.time() - recent[0].ts < settings.check_cooldown:
            return back(org, "exposure", "wait")
        try:
            findings = as_dicts(classify(provider.lookup(target), kev.entries))
            store.add_check(org.token, target, provider.name, findings)
        except ProviderError as e:
            store.add_check(org.token, target, provider.name, [], error=str(e))
            return back(org, "exposure", "failed")
        if target not in org.ips:
            org.ips.append(target)
            store.save(org)
        return back(org, "exposure")

    @app.get("/a/{token}/contacts", response_class=HTMLResponse)
    def contacts_page(request: Request, token: str):
        return render(request, "contacts.html", org=get_org(token), notice=notice_of(request))

    @app.post("/a/{token}/contacts")
    async def contacts_save(request: Request, token: str):
        org = get_org(token)
        form = await request.form()
        org.contacts = {key: str(form.get(key, "")).strip()[:200] for key, _, _ in documents.CONTACT_FIELDS}
        store.save(org)
        return back(org, "contacts", "saved")

    @app.get("/a/{token}/plan", response_class=HTMLResponse)
    def plan(request: Request, token: str):
        return render(request, "plan.html", org=get_org(token))

    @app.get("/a/{token}/tabletop", response_class=HTMLResponse)
    def tabletop(request: Request, token: str, scenario: str = ""):
        org = get_org(token)
        options = documents.available_scenarios(org.profile)
        chosen = next((s for s in options if s.id == scenario), None) or documents.suggested_scenario(org.profile)
        return render(request, "tabletop.html", org=org, scenario=chosen, options=options)

    @app.get("/a/{token}/report", response_class=HTMLResponse)
    def board_report(request: Request, token: str):
        org = get_org(token)
        done, total = actions.progress(org.profile, org.answers)
        return render(
            request, "report.html", org=org, done=done, total=total, exposure=exposure_summary(store, org),
            priorities=actions.priorities(org.profile, org.answers, limit=5),
            today=datetime.now(timezone.utc).strftime("%B %d, %Y"),
        )  # fmt: skip

    @app.get("/a/{token}/settings", response_class=HTMLResponse)
    def settings_page(request: Request, token: str):
        return render(request, "settings.html", org=get_org(token), notice=notice_of(request))

    @app.post("/a/{token}/settings")
    async def settings_save(request: Request, token: str):
        org = get_org(token)
        form = await request.form()
        org.profile = read_profile(form)
        email = str(form.get("email", "")).strip()[:200]
        org.email = email if "@" in email and " " not in email else ""
        store.save(org)
        return back(org, "settings", "saved")

    @app.post("/a/{token}/delete", response_class=HTMLResponse)
    def delete(request: Request, token: str):
        get_org(token)
        store.delete(token)
        return render(request, "deleted.html")

    return app


def _not_found():
    raise HTTPException(404)
