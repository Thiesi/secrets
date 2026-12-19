"""
Command line for operators (run as the service user, with the .env loaded):

    python -m nxsecrets.cli migrate                  create or update the database
    python -m nxsecrets.cli jobs                     periodic work (cron, every 10 minutes)
    python -m nxsecrets.cli backup OUTFILE           consistent copy of the database for the backup, without the
                                                     encrypted secrets (they never go into a backup)
    python -m nxsecrets.cli forget SUB               delete everything about the account with this subject
                                                     (hook for accounts deleted at the login service)
    python -m nxsecrets.cli disable EMAIL|SUB [REASON]  block an account in Secrets and end its sessions
    python -m nxsecrets.cli enable EMAIL|SUB
    python -m nxsecrets.cli test-mail TO             send a test mail through the configured transport
                                                     (also while SECRETS_MAIL_ENABLED=false)
    python -m nxsecrets.cli stats                    counts, no personal data

Access to Secrets is granted at the login service (nx-account grant ADDRESS secrets); admins have the
secrets-admin grant. Neither is managed here.
"""
import json
import logging
import os
import sqlite3
import sys

from . import mailer
from .config import settings
from .db import connect, db, migrate
from .jobs import run_all
from .util import now_iso


def _find_user(conn, who: str):
    who = who.strip()
    return conn.execute("SELECT * FROM users WHERE sub = ? OR email = ?", (who, who.lower())).fetchone()


def backup(outfile: str) -> dict:
    """
    Copy the live database with SQLite's backup API (consistent while the app runs), then delete the
    ciphertexts and the recipients' encrypted keys from the copy and compact it, so no encrypted secret ends up
    in a backup.
    Written to OUTFILE.tmp first and renamed, so a failed run never leaves a half-written file behind.
    """
    tmp = outfile + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    src = connect()
    dst = sqlite3.connect(tmp)
    try:
        src.backup(dst)
        dst.execute("PRAGMA journal_mode = DELETE")
        removed = dst.execute("UPDATE links SET ciphertext = NULL, iv = NULL, salt = NULL WHERE ciphertext IS NOT NULL").rowcount
        dst.execute("DELETE FROM link_keys")
        dst.commit()
        dst.execute("VACUUM")
        if dst.execute("SELECT COUNT(*) FROM links WHERE ciphertext IS NOT NULL").fetchone()[0]:
            raise RuntimeError("ciphertext left in the backup copy")
    finally:
        dst.close()
        src.close()
    os.replace(tmp, outfile)
    return {"file": outfile, "ciphertexts_removed": removed}


def main(argv: list[str]) -> int:
    logging.basicConfig(level=settings.log_level, format="%(levelname)s %(name)s: %(message)s")
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]
    migrate()
    if cmd == "migrate":
        print("database is up to date:", settings.db_path)
    elif cmd == "jobs":
        print(json.dumps(run_all()))
    elif cmd == "backup" and args:
        print(json.dumps(backup(args[0])))
    elif cmd == "forget" and args:
        with db() as conn:
            row = conn.execute("SELECT id FROM users WHERE sub = ?", (args[0],)).fetchone()
            if row is not None:
                conn.execute("DELETE FROM users WHERE id = ?", (row["id"],))   # cascades to sessions, shares, links, events
                conn.execute("INSERT INTO audit (at, action, target, detail) VALUES (?, 'forgotten', ?, 'cli')", (now_iso(), args[0]))
        print("done" if row else "no such account")   # both are success for the deletion hook
    elif cmd in ("disable", "enable") and args:
        with db() as conn:
            row = _find_user(conn, args[0])
            if row is not None:
                if cmd == "disable":
                    conn.execute("UPDATE users SET disabled_at = ?, disabled_reason = ? WHERE id = ?",
                                 (now_iso(), " ".join(args[1:]) or "disabled by operator", row["id"]))
                    conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
                else:
                    conn.execute("UPDATE users SET disabled_at = NULL, disabled_reason = NULL WHERE id = ?", (row["id"],))
                conn.execute("INSERT INTO audit (at, action, target, detail) VALUES (?, ?, ?, 'cli')", (now_iso(), cmd, row["email"]))
        print("done" if row else "no such account")
        return 0 if row else 1
    elif cmd == "test-mail" and args:
        msg = mailer.build(args[0], "Secrets: test mail",
                           f"This is a test mail from {settings.public_url}.\n\nPlease check the headers "
                           "(Authentication-Results: spf=..., dkim=...).\n")
        sent, failed = mailer.deliver([msg], force=True)   # the test comes before switching mail on
        via = settings.sendmail_path if settings.mail_transport == "sendmail" else f"{settings.smtp_host}:{settings.smtp_port}"
        print(f"sent={sent} failed={failed} via {via} from {settings.mail_from_address}")
        return 0 if sent else 1
    elif cmd == "stats":
        with db() as conn:
            q = lambda sql: conn.execute(sql).fetchone()[0]  # noqa: E731
            print(json.dumps({
                "users": q("SELECT COUNT(*) FROM users"), "admins": q("SELECT COUNT(*) FROM users WHERE is_admin = 1"),
                "disabled": q("SELECT COUNT(*) FROM users WHERE disabled_at IS NOT NULL"),
                "active_links": q("SELECT COUNT(*) FROM links WHERE state = 'active'"),
                "stored_ciphertexts": q("SELECT COUNT(*) FROM links WHERE ciphertext IS NOT NULL"),
            }))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
