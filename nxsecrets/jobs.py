"""
Periodic work, run by cron every 10 minutes (python -m nxsecrets.cli jobs):

- end expired links (delete their ciphertext) and tell creators about links that expired unopened
- delete metadata of links that ended more than `metadata_retention_days` ago
- delete stale sessions, unfinished sign-ins and browsers that haven't signed in for `device_retention_days`
"""
import logging
from datetime import timedelta

from . import notify
from .api import end_link, event
from .config import settings
from .db import db
from .util import iso, now_iso, utcnow

logger = logging.getLogger("nxsecrets.jobs")


def expire_links(conn) -> int:
    rows = conn.execute("SELECT id, share_id FROM links WHERE state = 'active' AND expires_at <= ?", (now_iso(),)).fetchall()
    for row in rows:
        end_link(conn, row["id"], "expired")
        event(conn, row["share_id"], row["id"], "expired")
    return len(rows)


def notify_expired(conn) -> int:
    shares = conn.execute(
        "SELECT s.*, u.email, u.name, u.lang FROM shares s JOIN users u ON u.id = s.user_id"
        " WHERE s.notify_expire = 1 AND s.closed_at IS NOT NULL AND s.expiry_notified_at IS NULL AND s.revoked_at IS NULL"
    ).fetchall()
    sent = 0
    for sh in shares:
        unopened = conn.execute("SELECT recipient FROM links WHERE share_id = ? AND state = 'expired' AND views = 0",
                                (sh["id"],)).fetchall()
        conn.execute("UPDATE shares SET expiry_notified_at = ? WHERE id = ?", (now_iso(), sh["id"]))
        if unopened:
            notify.expired_unopened(sh, sh, [r["recipient"] or "" for r in unopened])
            sent += 1
    return sent


def purge(conn) -> dict:
    cutoff = iso(utcnow() - timedelta(days=settings.metadata_retention_days))
    counts = {
        "shares": conn.execute("DELETE FROM shares WHERE closed_at IS NOT NULL AND closed_at < ?", (cutoff,)).rowcount,
        "sessions": conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now_iso(),)).rowcount,
        "logins": conn.execute("DELETE FROM logins WHERE expires_at < ?", (now_iso(),)).rowcount,
        "audit": conn.execute("DELETE FROM audit WHERE at < ?", (iso(utcnow() - timedelta(days=365)),)).rowcount,
    }
    conn.execute("DELETE FROM devices WHERE last_seen_at < ?", (iso(utcnow() - timedelta(days=settings.device_retention_days)),))
    # Safety net: no ciphertext may survive on a link that has ended.
    conn.execute("UPDATE links SET ciphertext = NULL, iv = NULL, salt = NULL WHERE state != 'active' AND ciphertext IS NOT NULL")
    conn.execute("DELETE FROM link_keys WHERE link_id IN (SELECT id FROM links WHERE state != 'active')")
    return counts


def run_all() -> dict:
    result = {}
    with db() as conn:
        result["expired"] = expire_links(conn)
        result["expiry_mails"] = notify_expired(conn)
    with db() as conn:
        result.update(purge(conn))
    logger.info("jobs: %s", result)
    return result
