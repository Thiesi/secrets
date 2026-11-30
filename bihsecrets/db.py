"""
SQLite storage.

One file, WAL mode. Each request opens a short connection via ``db()``; the
``with`` block is one transaction. Mails queued inside the block are sent
after it commits (see mailer.py), so a rolled-back action never sends mail
and SMTP never holds the database lock.

Schema changes are numbered steps in MIGRATIONS; ``migrate()`` applies the
missing ones at startup.
"""
import contextlib
import sqlite3
from collections.abc import Iterator
from pathlib import Path

from .config import settings

MIGRATIONS: list[str] = [
    # 1: initial schema
    """
    CREATE TABLE users (
        id              INTEGER PRIMARY KEY,
        email           TEXT NOT NULL UNIQUE,
        name            TEXT NOT NULL,
        password_hash   TEXT NOT NULL,
        is_admin        INTEGER NOT NULL DEFAULT 0,
        lang            TEXT,
        created_at      TEXT NOT NULL,
        verified_at     TEXT,
        confirmed_until TEXT,
        reconfirm_sent_at TEXT,
        last_login_at   TEXT,
        failed_logins   INTEGER NOT NULL DEFAULT 0,
        locked_until    TEXT,
        totp_secret     TEXT,
        totp_enabled    INTEGER NOT NULL DEFAULT 0,
        totp_last_step  INTEGER,
        disabled_at     TEXT,
        disabled_reason TEXT
    );

    CREATE TABLE sessions (
        id_hash      TEXT PRIMARY KEY,
        user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        stage        TEXT NOT NULL,              -- 'totp' (password ok, code pending) or 'full'
        created_at   TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        expires_at   TEXT NOT NULL,
        browser      TEXT
    );
    CREATE INDEX sessions_user ON sessions(user_id);

    CREATE TABLE tokens (
        token_hash TEXT PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        purpose    TEXT NOT NULL,                -- verify | reset | reconfirm
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at    TEXT
    );

    CREATE TABLE shares (
        id             INTEGER PRIMARY KEY,
        user_id        INTEGER REFERENCES users(id) ON DELETE CASCADE,  -- NULL: anonymous
        label          TEXT,
        kind           TEXT,                     -- generator type, for the dashboard only
        mode           TEXT NOT NULL,            -- single | personal | shared
        has_passphrase INTEGER NOT NULL DEFAULT 0,
        max_views      INTEGER NOT NULL,
        notify_open    INTEGER NOT NULL DEFAULT 0,
        notify_expire  INTEGER NOT NULL DEFAULT 0,
        created_at     TEXT NOT NULL,
        expires_at     TEXT NOT NULL,
        revoked_at     TEXT,
        expiry_notified_at TEXT,
        closed_at      TEXT                      -- every link ended; retention counts from here
    );
    CREATE INDEX shares_user ON shares(user_id, created_at);

    CREATE TABLE links (
        id          TEXT PRIMARY KEY,            -- 128-bit, base64url (in the URL path)
        share_id    INTEGER NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
        recipient   TEXT,                        -- e-mail address, if mailed
        ciphertext  BLOB,                        -- NULL once ended
        iv          BLOB,
        salt        BLOB,
        kdf_iter    INTEGER,
        probe_hash  BLOB NOT NULL,
        auth_hash   BLOB NOT NULL,
        max_views   INTEGER NOT NULL,
        views       INTEGER NOT NULL DEFAULT 0,
        failures    INTEGER NOT NULL DEFAULT 0,
        state       TEXT NOT NULL DEFAULT 'active',  -- active | consumed | expired | revoked | destroyed
        created_at  TEXT NOT NULL,
        expires_at  TEXT NOT NULL,
        ended_at    TEXT,
        mailed_at   TEXT,
        last_view_at TEXT
    );
    CREATE INDEX links_share ON links(share_id);
    CREATE INDEX links_active ON links(state, expires_at);

    CREATE TABLE events (
        id       INTEGER PRIMARY KEY,
        share_id INTEGER NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
        link_id  TEXT,
        at       TEXT NOT NULL,
        type     TEXT NOT NULL,                  -- created mailed opened failed destroyed revoked expired extended
        zone     TEXT,                           -- internal | external | NULL (unknown)
        browser  TEXT,
        detail   TEXT
    );
    CREATE INDEX events_share ON events(share_id, at);

    CREATE TABLE audit (
        id       INTEGER PRIMARY KEY,
        at       TEXT NOT NULL,
        actor_id INTEGER,
        action   TEXT NOT NULL,
        target   TEXT,
        detail   TEXT
    );
    """,
]


def connect(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or settings.db_path, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


@contextlib.contextmanager
def db() -> Iterator[sqlite3.Connection]:
    """One transaction. Mails queued inside are delivered after a successful commit."""
    from . import mailer  # local import: mailer imports config only, but keep startup order simple

    conn = connect()
    token = mailer.pending.set([])
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        queued = mailer.pending.get() or []
    finally:
        mailer.pending.reset(token)
        conn.close()
    if queued:
        mailer.deliver(queued)


def migrate(path: str | None = None) -> None:
    target = Path(path or settings.db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(str(target))
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        for number, script in enumerate(MIGRATIONS, start=1):
            if number <= version:
                continue
            conn.executescript("BEGIN;\n" + script + f"\nPRAGMA user_version = {number};\nCOMMIT;")
    finally:
        conn.close()
