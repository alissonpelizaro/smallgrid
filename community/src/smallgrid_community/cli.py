"""Command line: smallgrid-community serve | recheck | kev-update."""

from __future__ import annotations

import argparse

from . import __version__
from .db import Store
from .exposure import Kev, ProviderError
from .settings import Settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="smallgrid-community", description="SmallGrid Community web app.")
    parser.add_argument("--version", action="version", version=f"smallgrid-community {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the web app")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    sub.add_parser("recheck", help="re-check every verified address and email utilities about new exposure")
    sub.add_parser("kev-update", help="download the latest CISA Known Exploited Vulnerabilities catalog")
    args = parser.parse_args(argv)
    settings = Settings.from_env()

    if args.command == "serve":
        import uvicorn

        from .app import create_app

        uvicorn.run(create_app(settings), host=args.host, port=args.port, proxy_headers=False)
        return 0

    if args.command == "kev-update":
        try:
            count = Kev(settings.data_dir).refresh()
        except ProviderError as e:
            print(f"error: {e}")
            return 1
        print(f"KEV catalog updated: {count} vulnerabilities")
        return 0

    from .app import make_provider
    from .notify import recheck, smtp_mailer

    provider = make_provider(settings)
    if provider is None:
        print("error: the exposure provider is set to 'none'")
        return 1
    stats = recheck(settings, Store(settings.db_path), provider, Kev(settings.data_dir), smtp_mailer(settings))
    print(", ".join(f"{k}: {v}" for k, v in stats.items()))
    return 1 if stats["errors"] else 0
