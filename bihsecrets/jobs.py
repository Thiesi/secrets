"""
Periodic work, run by secrets-jobs.timer every 10 minutes (python -m bihsecrets.cli jobs):

- end expired links (delete their ciphertext) and tell creators about links that expired unopened
- delete metadata of links that ended more than `metadata_retention_days` ago
- delete accounts that were never confirmed (after 7 days), stale sessions and tokens
- yearly re-confirmation: ask by mail, disable accounts that don't confirm within the grace period
"""
import logging
from datetime import timedelta

from . import auth, notify
from .api import end_link, event
from .config import settings
from .db import db
from .util import iso, now_iso, utcnow

logger = logging.getLogger("bihsecrets.jobs")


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
        "unconfirmed_users": conn.execute("DELETE FROM users WHERE verified_at IS NULL AND created_at < ?",
                                          (iso(utcnow() - timedelta(days=7)),)).rowcount,
        "sessions": conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now_iso(),)).rowcount,
        "tokens": conn.execute("DELETE FROM tokens WHERE expires_at < ? OR used_at IS NOT NULL", (iso(utcnow() - timedelta(days=1)),)).rowcount,
        "audit": conn.execute("DELETE FROM audit WHERE at < ?", (iso(utcnow() - timedelta(days=365)),)).rowcount,
    }
    # Safety net: no ciphertext may survive on a link that has ended.
    conn.execute("UPDATE links SET ciphertext = NULL, iv = NULL, salt = NULL WHERE state != 'active' AND ciphertext IS NOT NULL")
    return counts


def reconfirm(conn) -> dict:
    now = now_iso()
    asked = disabled = 0
    due = conn.execute("SELECT * FROM users WHERE verified_at IS NOT NULL AND disabled_at IS NULL AND confirmed_until < ? AND reconfirm_sent_at IS NULL",
                       (now,)).fetchall()
    for user in due:
        deadline = iso(utcnow() + timedelta(days=settings.reconfirm_grace_days))
        token = auth.issue_token(conn, user["id"], "reconfirm", settings.reconfirm_grace_days * 24)
        notify.reconfirm(user["email"], user["name"], token, user["lang"] or "en", deadline)
        conn.execute("UPDATE users SET reconfirm_sent_at = ? WHERE id = ?", (now, user["id"]))
        asked += 1
    cutoff = iso(utcnow() - timedelta(days=settings.reconfirm_grace_days))
    stale = conn.execute("SELECT id, email FROM users WHERE disabled_at IS NULL AND reconfirm_sent_at IS NOT NULL AND reconfirm_sent_at < ? AND confirmed_until < ?",
                         (cutoff, now)).fetchall()
    for user in stale:
        conn.execute("UPDATE users SET disabled_at = ?, disabled_reason = 'not re-confirmed' WHERE id = ?", (now, user["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        conn.execute("INSERT INTO audit (at, action, target, detail) VALUES (?, 'disabled', ?, 'not re-confirmed')", (now, user["email"]))
        disabled += 1
    return {"asked": asked, "disabled": disabled}


def run_all() -> dict:
    result = {}
    with db() as conn:
        result["expired"] = expire_links(conn)
        result["expiry_mails"] = notify_expired(conn)
    with db() as conn:
        result.update(purge(conn))
    with db() as conn:
        result.update(reconfirm(conn))
    logger.info("jobs: %s", result)
    return result
