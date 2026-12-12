"""SQLite storage. One row per utility, keyed by an unguessable token; one row per exposure check."""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
    token    TEXT PRIMARY KEY,
    created  REAL NOT NULL,
    updated  REAL NOT NULL,
    profile  TEXT NOT NULL DEFAULT '{}',
    answers  TEXT NOT NULL DEFAULT '{}',
    contacts TEXT NOT NULL DEFAULT '{}',
    email    TEXT NOT NULL DEFAULT '',
    ips      TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS checks (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    token    TEXT NOT NULL REFERENCES orgs(token) ON DELETE CASCADE,
    ip       TEXT NOT NULL,
    ts       REAL NOT NULL,
    source   TEXT NOT NULL,
    findings TEXT NOT NULL,
    error    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS checks_token ON checks(token, ts);
"""
JSON_FIELDS = ("profile", "answers", "contacts", "ips")


@dataclass
class Org:
    token: str
    created: float
    updated: float
    profile: dict = field(default_factory=dict)
    answers: dict = field(default_factory=dict)
    contacts: dict = field(default_factory=dict)
    email: str = ""
    ips: list = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.profile.get("name") or "Your utility"


@dataclass
class Check:
    id: int
    token: str
    ip: str
    ts: float
    source: str
    findings: list
    error: str


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        with self._db() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def create(self, profile: dict) -> Org:
        now = time.time()
        org = Org(secrets.token_urlsafe(16), now, now, profile=profile)
        with self._db() as db:
            db.execute(
                "INSERT INTO orgs (token, created, updated, profile) VALUES (?, ?, ?, ?)",
                (org.token, now, now, json.dumps(profile)),
            )
        return org

    def get(self, token: str) -> Org | None:
        with self._db() as db:
            row = db.execute("SELECT * FROM orgs WHERE token = ?", (token,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        for name in JSON_FIELDS:
            data[name] = json.loads(data[name])
        return Org(**data)

    def save(self, org: Org) -> None:
        org.updated = time.time()
        with self._db() as db:
            db.execute(
                "UPDATE orgs SET updated = ?, profile = ?, answers = ?, contacts = ?, email = ?, ips = ? WHERE token = ?",
                (
                    org.updated, json.dumps(org.profile), json.dumps(org.answers), json.dumps(org.contacts),
                    org.email, json.dumps(org.ips), org.token,
                ),
            )  # fmt: skip

    def delete(self, token: str) -> None:
        with self._db() as db:
            db.execute("DELETE FROM orgs WHERE token = ?", (token,))

    def add_check(self, token: str, ip: str, source: str, findings: list, error: str = "") -> Check:
        ts = time.time()
        with self._db() as db:
            cur = db.execute(
                "INSERT INTO checks (token, ip, ts, source, findings, error) VALUES (?, ?, ?, ?, ?, ?)",
                (token, ip, ts, source, json.dumps(findings), error),
            )
        return Check(cur.lastrowid, token, ip, ts, source, findings, error)

    def checks(self, token: str, ip: str | None = None, limit: int = 20) -> list[Check]:
        query, args = "SELECT * FROM checks WHERE token = ?", [token]
        if ip:
            query, args = query + " AND ip = ?", args + [ip]
        with self._db() as db:
            rows = db.execute(query + " ORDER BY ts DESC LIMIT ?", (*args, limit)).fetchall()
        return [Check(**{**dict(r), "findings": json.loads(r["findings"])}) for r in rows]

    def latest_by_ip(self, token: str) -> dict[str, Check]:
        latest: dict[str, Check] = {}
        for c in self.checks(token, limit=200):
            if not c.error:
                latest.setdefault(c.ip, c)
        return latest

    def orgs_with_email(self) -> list[Org]:
        with self._db() as db:
            tokens = [r[0] for r in db.execute("SELECT token FROM orgs WHERE email != '' AND ips != '[]'")]
        return [o for o in map(self.get, tokens) if o]
