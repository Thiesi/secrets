"""
Command line for operators (run as the service user, with the .env loaded):

    python -m bihsecrets.cli migrate                 create or update the database
    python -m bihsecrets.cli jobs                    periodic work (secrets-jobs.timer)
    python -m bihsecrets.cli make-admin EMAIL        grant the admin role (the account must exist)
    python -m bihsecrets.cli revoke-admin EMAIL
    python -m bihsecrets.cli confirm EMAIL           mark the address as confirmed without the mail link
    python -m bihsecrets.cli disable EMAIL [REASON]  disable an account and end its sessions
    python -m bihsecrets.cli enable EMAIL
    python -m bihsecrets.cli test-mail TO            send a test mail through the configured SMTP server
                                                     (also while SECRETS_MAIL_ENABLED=false)
    python -m bihsecrets.cli stats                   counts, no personal data
"""
import json
import logging
import sys

from . import mailer
from .config import settings
from .db import db, migrate
from .jobs import run_all
from .util import now_iso


def _user_update(email: str, sql: str, *args) -> int:
    with db() as conn:
        n = conn.execute(sql, (*args, email.strip().lower())).rowcount
        if n:
            conn.execute("INSERT INTO audit (at, action, target, detail) VALUES (?, ?, ?, 'cli')",
                         (now_iso(), sql.split("SET", 1)[1].split("=")[0].strip(), email))
    return n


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
    elif cmd in ("make-admin", "revoke-admin") and args:
        n = _user_update(args[0], "UPDATE users SET is_admin = ? WHERE email = ?", 1 if cmd == "make-admin" else 0)
        print("done" if n else "no such account")
        return 0 if n else 1
    elif cmd == "disable" and args:
        reason = " ".join(args[1:]) or "disabled by operator"
        n = _user_update(args[0], "UPDATE users SET disabled_at = ?, disabled_reason = ? WHERE email = ?", now_iso(), reason)
        with db() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?)", (args[0].lower(),))
        print("done" if n else "no such account")
        return 0 if n else 1
    elif cmd == "confirm" and args:
        from .auth import confirm_manually
        with db() as conn:
            row = conn.execute("SELECT id FROM users WHERE email = ?", (args[0].strip().lower(),)).fetchone()
            if row is not None:
                confirm_manually(conn, row["id"], None, "cli")
        print("done" if row else "no such account")
        return 0 if row else 1
    elif cmd == "enable" and args:
        n = _user_update(args[0], "UPDATE users SET disabled_at = NULL, disabled_reason = NULL WHERE email = ?")
        print("done" if n else "no such account")
        return 0 if n else 1
    elif cmd == "test-mail" and args:
        msg = mailer.build(args[0], "BIH Secrets: test mail",
                           f"This is a test mail from {settings.base_url}.\n\nPlease check the headers "
                           "(Authentication-Results: spf=..., dkim=...).\n")
        sent, failed = mailer.deliver([msg], force=True)   # the test comes before switching mail on
        print(f"sent={sent} failed={failed} via {settings.smtp_host}:{settings.smtp_port} from {settings.mail_from_address}")
        return 0 if sent else 1
    elif cmd == "stats":
        with db() as conn:
            q = lambda sql: conn.execute(sql).fetchone()[0]  # noqa: E731
            print(json.dumps({
                "users": q("SELECT COUNT(*) FROM users"), "confirmed": q("SELECT COUNT(*) FROM users WHERE verified_at IS NOT NULL"),
                "admins": q("SELECT COUNT(*) FROM users WHERE is_admin = 1"),
                "active_links": q("SELECT COUNT(*) FROM links WHERE state = 'active'"),
                "stored_ciphertexts": q("SELECT COUNT(*) FROM links WHERE ciphertext IS NOT NULL"),
            }))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
